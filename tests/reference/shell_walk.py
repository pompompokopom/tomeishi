# tests/reference/shell_walk.py
"""トークン列をたどり、変数・現在地・入れ子のシェルを解決した「実行され得るコマンド」の一覧を作る。"""

from __future__ import annotations

import re

from shell_nested import expand
from shell_parse import Lexer
from shell_scope import UNKNOWN, Arg, Command, Scope, echoed, make_arg, produced_text, verb_name
from shell_tokens import BASH, POWERSHELL, Budget, Part, ShellLimitError, Token

MAX_DEPTH = 6
MAX_COMMANDS = 2000
CD_VERBS = frozenset({"cd", "chdir", "pushd", "popd", "set-location", "sl", "push-location", "pop-location"})
READ_INTO_VARS = frozenset({"read", "mapfile", "readarray", "getopts", "printf", "unset", "set-variable", "sv", "new-variable", "nv"})
DECLARES = frozenset({"export", "declare", "local", "readonly", "typeset"})
OPENERS = frozenset({"if", "while", "until", "case", "select"})
CLOSERS = frozenset({"fi", "done", "esac"})
FILLERS = frozenset({"then", "do", "else", "elif", "!", "function"})
ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)(\+?)=")
PROPERTY_RE = re.compile(r"^\$?\w+(?:\.\w+)*$")
STATEMENT_ENDS = frozenset({"\n", ";", "&&", "||", "&", ";;"})
PIPED_PROGRAMS = frozenset({"python", "python3", "py", "node", "perl", "ruby", "php"})
INJECTED = "(代入)"  # 環境変数としてコマンドへ渡る値を表す、仮のコマンド名
PASSED = "(渡す値)"
GATE_WORD_RE = re.compile(r"\.claude|githooks|\.git/", re.IGNORECASE)


class Walker:
    """1つのコマンド文字列をたどる。入れ子は子の Walker に任せる。"""

    def __init__(self, scope: Scope, depth: int = 0) -> None:
        if depth > MAX_DEPTH:
            raise ShellLimitError("シェルの入れ子が深すぎます")
        self.scope, self.depth = scope, depth
        self.commands: list[Command] = []
        self.pipe: list[Command] = []
        self.reads: list[Token] = []
        self.compound = 0
        self.prev_op = "\n"
        self.last_certain = False

    def walk(self, text: str) -> list[Command]:
        """解析して、実行され得るコマンドの一覧を返す。"""
        words: list[Token] = []
        writes: list[Token] = []
        stdin: list[Token] = []
        stack: list[Scope] = []
        bucket: list[Token] | None = None
        for tok in [*Lexer(text, self.scope.dialect).tokenize(), Token("op", "\n")]:
            for part in tok.parts:
                if part.kind == "sub":
                    self._child(self.scope.dialect, part.text)
            if tok.kind == "word":
                (words if bucket is None else bucket).append(tok)
                bucket = None
            elif tok.kind == "redir":
                bucket = {">": writes, "<<<": stdin}.get(tok.text, self.reads)
            elif tok.kind == "heredoc":
                stdin.append(tok)
            else:
                self._finish(words, writes, stdin, tok.text)
                words, writes, stdin, bucket = [], [], [], None
                self._enter_or_leave(tok.text, stack)
        return self.commands

    def _enter_or_leave(self, op: str, stack: list[Scope]) -> None:
        if op == "(":
            stack.append(self.scope.copy())
        elif op == ")" and stack:
            self.scope = stack.pop()
        elif op in ("{", "}"):
            self.compound = max(0, self.compound + (1 if op == "{" else -1))
        if op in STATEMENT_ENDS:
            self.pipe = []
        self.prev_op = op

    def _child(self, dialect: str, text: str) -> None:
        self.commands.extend(Walker(self.scope.copy(dialect), self.depth + 1).walk(text))
        if len(self.commands) > MAX_COMMANDS:
            raise ShellLimitError("コマンドの数が多すぎます")

    def _finish(self, words: list[Token], writes: list[Token], stdin: list[Token], op: str) -> None:
        rest = self._strip_keywords(words)
        chained = self.prev_op == "&&" and self.last_certain
        certain = (self.compound == 0 and op not in ("|", "|&", "&")
                   and (self.prev_op in ("\n", ";", "(") or chained))
        self.last_certain = False
        if self._loop_variable(rest):
            return
        rest = self._assignments(rest, op, certain)
        arg = self.scope.arg
        if self.reads:
            scope = self.scope
            self.commands.append(Command("", [], [], [], scope.cwds, scope.cwd_unknown, reads=[arg(t) for t in self.reads]))
            self.reads = []
        if self._is_ps_expression(rest, op):
            rest = []
        if rest or writes:
            if op == "(" and self.scope.dialect == POWERSHELL and rest:
                rest = [*rest, Token("word", "(式)", (Part("unknown", ""),))]  # 引数が式なので、対象は確定できない
            self._emit([arg(t) for t in rest], [arg(t) for t in writes], [arg(t) for t in stdin], certain)

    def _is_ps_expression(self, rest: list[Token], op: str) -> bool:
        """PowerShell の $x や $_.Name だけの文。値を出力するだけで、何も実行しない。"""
        return (self.scope.dialect == POWERSHELL and len(rest) == 1 and self.prev_op != "&" and op != "("
                and bool(rest[0].parts) and rest[0].parts[0].kind == "var" and bool(PROPERTY_RE.match(rest[0].text)))

    def _strip_keywords(self, words: list[Token]) -> list[Token]:
        rest = list(words)
        while rest and rest[0].text in OPENERS | CLOSERS | FILLERS:
            word = rest.pop(0).text
            if word in OPENERS:
                self.compound += 1
            elif word in CLOSERS:
                self.compound = max(0, self.compound - 1)
        return rest

    def _loop_variable(self, words: list[Token]) -> bool:
        """for X in a b c / foreach ($x in ...) のループ変数を登録する。"""
        texts = [w.text for w in words]
        if texts and texts[0] == "for" and self.scope.dialect == BASH:
            self.compound += 1
            words = words[1:]
        elif not (self.scope.dialect == POWERSHELL and len(texts) > 1 and texts[0].startswith("$") and texts[1].lower() == "in"):
            return False
        if not words:
            return True
        shapes = tuple(shape for tok in words[2:] for shape in self.scope.arg(tok).shapes)
        self.scope.assign(words[0].text.lstrip("$"), shapes or UNKNOWN, False)
        return True

    def _assignments(self, words: list[Token], op: str, certain: bool) -> list[Token]:
        """先頭の代入を取り込み、残りの語を返す。"""
        rest = list(words)
        if self.scope.dialect == POWERSHELL:
            return self._ps_assignment(rest, op, certain)
        if rest and rest[0].text in DECLARES:
            for tok in rest[1:]:
                self._bash_assign(tok, op, certain)
            return []
        while rest and self._bash_assign(rest[0], op, certain and len(rest) == 1):
            tok = rest.pop(0)
            if rest and GATE_WORD_RE.search(tok.text):  # P=~/.claude/... cmd のように、コマンドへ渡る値
                scope, value = self.scope, self.scope.arg(tok)
                self.commands.append(Command(INJECTED, [Arg(PASSED, (PASSED,)), value], [], [], scope.cwds, scope.cwd_unknown))
        return rest

    def _bash_assign(self, tok: Token, op: str, certain: bool) -> bool:
        m = ASSIGN_RE.match(tok.parts[0].text) if tok.parts and tok.parts[0].kind == "lit" else None
        if not m:
            return False
        name, scope = m.group(1), self.scope
        raw = scope.raw((Part("lit", tok.parts[0].text[m.end():]), *tok.parts[1:]))
        if m.group(2):
            raw = tuple(old + new for old in scope.lookup(name) for new in raw)
        scope.assign(name, UNKNOWN if op == "(" else raw, certain)
        if name.startswith("GIT_CONFIG") or re.search(r"\s", tok.text):  # コマンドとして実行される環境変数に備え、後で調べる
            value = make_arg(tok.text[m.end():], raw)
            self.commands.append(Command(INJECTED, [Arg(name, (name,)), value], [], [], scope.cwds, scope.cwd_unknown))
        self.last_certain = certain
        return True

    def _ps_assignment(self, rest: list[Token], op: str, certain: bool) -> list[Token]:
        if not rest or not rest[0].parts or rest[0].parts[0].kind != "var":
            return rest
        name, tail = rest[0].parts[0].text, rest[0].parts[1:]
        appended = len(rest) > 1 and rest[1].text == "+="
        if tail and tail[0].kind == "lit" and tail[0].text.startswith("="):
            values = [Token("word", rest[0].text, (Part("lit", tail[0].text[1:]), *tail[1:])), *rest[1:]]
        elif not tail and len(rest) > 1 and (appended or rest[1].text == "="):
            values = rest[2:]
        else:
            return rest
        single = len(values) == 1 and op not in ("(", "|", "{") and not appended
        self.scope.assign(name, self.scope.raw(values[0].parts) if single else UNKNOWN, certain)
        return [] if single else values

    def _emit(self, args: list[Arg], writes: list[Arg], stdin: list[Arg], certain: bool, outer: Command | None = None) -> None:
        """実行され得るコマンドを登録する。outer は sudo などの前置きで、パイプの入力を引き継ぐ。"""
        verbs: tuple[str | None, ...] = ("",)
        if args:
            verbs = (None,) if args[0].values is None else args[0].values
        for verb in verbs:
            Budget.check()
            if len(self.commands) > MAX_COMMANDS:
                raise ShellLimitError("コマンドの数が多すぎます")
            name = None if verb is None else verb_name(verb)
            scope, piped = self.scope, list(outer.piped if outer else self.pipe)
            text = produced_text(piped[-1]) if name in PIPED_PROGRAMS and piped else None
            given = [*stdin, Arg("(パイプの内容)", (text,))] if text else stdin
            cmd = Command(name, args[1:], writes, given, scope.cwds, scope.cwd_unknown, piped, verb or "")
            self.commands.append(cmd)
            self.pipe.append(cmd)
            self._follow(cmd, certain and len(verbs) == 1)

    def _follow(self, cmd: Command, certain: bool) -> None:
        """コマンドの種類に応じて、現在地・変数・入れ子の内容を反映する。"""
        if cmd.verb in CD_VERBS:
            self.last_certain = self.scope.change_dir(cmd, certain)
            return
        if cmd.verb in READ_INTO_VARS:
            self._read_into_vars(cmd)
            return
        plan = expand(cmd)
        cmd.delegated = plan.delegated
        outside = self.scope
        if plan.folder is not None:
            self.scope = outside.copy()
            self.scope.change_dir(Command("cd", [plan.folder], [], [], outside.cwds, outside.cwd_unknown), True)
        for dialect, text in plan.scripts:
            if text is None:
                self.commands.append(Command(None, cmd.args, [], cmd.stdin, cmd.cwds, cmd.cwd_unknown, cmd.piped))
            else:
                self._child(dialect, text)
        for inner in plan.inner:
            self._emit(inner, [], cmd.stdin, False, cmd)
        self.scope = outside

    def _read_into_vars(self, cmd: Command) -> None:
        """read X や printf -v X で設定される変数。printf は結果を求められることがある。"""
        if cmd.verb == "printf":
            values = [a.values[0] if a.values and len(a.values) == 1 else None for a in cmd.args]
            if len(values) > 2 and values[0] == "-v":
                text = None if None in values[2:] else echoed("printf", [v or "" for v in values[2:]])
                self.scope.assign(cmd.args[1].text, UNKNOWN if text is None else (text,), True)
            return
        for arg in cmd.args:
            if re.fullmatch(r"\w+", arg.text):
                self.scope.assign(arg.text, UNKNOWN, True)


def walk_command(text: str, dialect: str, cwd: str) -> list[Command]:
    """コマンド文字列から、実行され得るコマンドの一覧を返す。解釈できなければ ShellSyntaxError。"""
    return Walker(Scope(dialect, (cwd,), {})).walk(text)
