# tests/reference/shell_parse.py
"""Bash / PowerShell コマンドの字句解析。実行はせず、語・演算子・リダイレクト・ヒアドキュメントに分ける。

解釈できない入力は ShellSyntaxError を投げる（呼び出し側が厳しい判定へ切り替える）。
"""

from __future__ import annotations

import re

from shell_tokens import BASH, MAX_COMMAND_CHARS, POWERSHELL, Part, ShellSyntaxError, Token, decode_ansi

VAR_NAME_RE = re.compile(r"(?:env:)?[A-Za-z_]\w*", re.IGNORECASE)
HEREDOC_RE = re.compile(r"[ \t]*(['\"]?)\\?([\w.\-]+)\1(?=[\s;&|<>()]|$)")
ANSI_QUOTE_RE = re.compile(r"'((?:[^'\\]|\\.)*)'", re.DOTALL)
FD_DUP_RE = re.compile(r"[<>]&(?:\d+|-)")
REDIRECT_RE = re.compile(r"<<<|&>>?|>>|>\||>&|<>|<&|[<>]")
# PowerShell は、曲がった引用符・長いダッシュ・Unicode の空白を、ASCII の同じ記号として扱う
PS_SAME = str.maketrans({
    **dict.fromkeys("\u2018\u2019\u201a\u201b", "'"), **dict.fromkeys("\u201c\u201d\u201e", '"'), **dict.fromkeys("\u2013\u2014\u2015", "-"),
    **dict.fromkeys("\u00a0\u0085\u000b\u000c\u2028\u2029\u202f\u205f\u3000", " "), **{chr(code): " " for code in range(0x2000, 0x200B)},
})


class Lexer:
    """1つのコマンド文字列をトークン列へ変換する。"""

    def __init__(self, text: str, dialect: str) -> None:
        if len(text) > MAX_COMMAND_CHARS:
            raise ShellSyntaxError("コマンドが長すぎます")
        self.ps = dialect == POWERSHELL
        self.s = text.translate(PS_SAME) if self.ps else text
        self.escape = "`" if self.ps else "\\"
        self.i = 0
        self.tokens: list[Token] = []
        self.parts: list[Part] = []
        self.in_word = False
        self.heredocs: list[tuple[int, str, bool, bool]] = []  # 位置、終端の語、展開しないか、行頭のタブを無視するか

    def tokenize(self) -> list[Token]:
        """全体を解析してトークン列を返す。"""
        while self.i < len(self.s):
            self._step()
        self._flush()
        if self.heredocs:
            raise ShellSyntaxError("ヒアドキュメントの終端がありません")
        return self.tokens

    def _add(self, kind: str, text: str) -> None:
        self.in_word = True
        if kind == "lit" and self.parts and self.parts[-1].kind == "lit":
            self.parts[-1] = Part("lit", self.parts[-1].text + text)
        else:
            self.parts.append(Part(kind, text))

    def _flush(self) -> None:
        if self.in_word:
            text = "".join(p.text if p.kind == "lit" else f"${p.text}" for p in self.parts)
            self.tokens.append(Token("word", text, tuple(self.parts)))
        self.parts, self.in_word = [], False

    def _op(self, text: str) -> None:
        self._flush()
        self.tokens.append(Token("op", text))
        self.i += len(text)

    def _step(self) -> None:
        c = self.s[self.i]
        if c in " \t\r":
            self._flush()
            self.i += 1
        elif c == "\n":
            self._op("\n")
            self._read_heredocs()
        elif self.ps and self.s.startswith("<#", self.i):
            end = self.s.find("#>", self.i)
            if end < 0:
                raise ShellSyntaxError("コメントが閉じていません")
            self._flush()
            self.i = end + 2
        elif c == "#" and not self.in_word:
            end = self.s.find("\n", self.i)
            self.i = len(self.s) if end < 0 else end
        elif c in "<>" or self.s.startswith("&>", self.i):
            self._redirect()
        elif c in ";|&()" or self._is_brace_op(c):
            pair = self.s[self.i:self.i + 2]  # @slice-ok: 2文字演算子
            self._op(pair if pair in ("&&", "||", ";;", "|&") else c)
        else:
            self._word_char(c)

    def _word_char(self, c: str) -> None:
        if self.ps and not self.in_word and self.s.startswith(("@'", '@"'), self.i):
            self._here_string()
        elif c == "'":
            self._single_quote()
        elif c == '"':
            self.i += 1
            self._double_quoted()
        elif c == self.escape:
            self._escaped()
        elif c == "`":
            self._backtick()
        elif c == "$":
            self._dollar(False)
        else:
            self._add("lit", c)
            self.i += 1

    def _is_brace_op(self, c: str) -> bool:
        if c not in "{}":
            return False
        if self.ps:
            return True
        after = self.s[self.i + 1:self.i + 2]
        return not self.in_word and (after == "" or after in " \t\r\n;")

    def _escaped(self) -> None:
        nxt = self.s[self.i + 1:self.i + 2]
        if nxt == "\r" and self.s[self.i + 2:self.i + 3] == "\n":
            self.i += 1
        elif nxt not in ("", "\n"):
            self._add("lit", nxt)
        self.i += 2

    def _single_quote(self) -> None:
        end = self.s.find("'", self.i + 1)
        if end < 0:
            raise ShellSyntaxError("単一引用符が閉じていません")
        self._add("lit", self.s[self.i + 1:end])
        self.i = end + 1
        if self.ps and self.s.startswith("'", self.i):
            self._add("lit", "'")

    def _double_quoted(self) -> None:
        """開始の引用符を読んだ後から、閉じる引用符までを読む。"""
        self._add("lit", "")
        while self.i < len(self.s):
            c = self.s[self.i]
            if c != '"':
                self._quoted_char(c)
                continue
            self.i += 1
            if not (self.ps and self.s.startswith('"', self.i)):
                return
            self._add("lit", '"')
            self.i += 1
        raise ShellSyntaxError("二重引用符が閉じていません")

    def _quoted_char(self, c: str) -> None:
        nxt = self.s[self.i + 1:self.i + 2]
        if c == self.escape and (self.ps or nxt in ("$", "`", '"', "\\", "\n")):
            self._escaped()
        elif c == "$":
            self._dollar(True)
        elif c == "`" and not self.ps:
            self._backtick()
        else:
            self._add("lit", c)
            self.i += 1

    def _here_string(self) -> None:
        quote = self.s[self.i + 1]
        end = self.s.find(f"\n{quote}@", self.i)
        if end < 0:
            raise ShellSyntaxError("ヒア文字列が閉じていません")
        body = self.s[self.i + 2:end]
        self.i = end + 3
        self._add_body(body, quote == '"')

    def _add_body(self, body: str, expand: bool) -> None:
        if not expand:
            self._add("lit", body)
            return
        inner = Lexer(body, POWERSHELL if self.ps else BASH)
        while inner.i < len(inner.s):
            inner._quoted_char(inner.s[inner.i])
        for part in inner.parts:
            self._add(part.kind, part.text)

    def _backtick(self) -> None:
        end = self.s.find("`", self.i + 1)
        if end < 0:
            raise ShellSyntaxError("バッククォートが閉じていません")
        self._add("sub", self.s[self.i + 1:end])
        self.i = end + 1

    def _dollar(self, quoted: bool) -> None:
        nxt = self.s[self.i + 1:self.i + 2]
        name = VAR_NAME_RE.match(self.s, self.i + 1)
        ansi = ANSI_QUOTE_RE.match(self.s, self.i + 1) if nxt == "'" and not self.ps and not quoted else None
        if nxt == "(":
            end = self._match_close(self.i + 1, "(", ")")
            self._add("sub", self.s[self.i + 2:end])
            self.i = end + 1
        elif nxt == "{":
            self._braced_var()
        elif ansi:
            self._add("lit", decode_ansi(ansi.group(1)))
            self.i = ansi.end()
        elif name:
            text = name.group(0) if self.ps else name.group(0).split(":", 1)[0]
            self._add("var", text)
            self.i += 1 + len(text)
        elif nxt and nxt in "@*#?$!-0123456789":
            self._add("unknown", nxt)
            self.i += 2
        else:
            self._add("lit", "$")
            self.i += 1

    def _braced_var(self) -> None:
        end = self._match_close(self.i + 1, "{", "}")
        inner = self.s[self.i + 2:end]
        self.i = end + 1
        if VAR_NAME_RE.fullmatch(inner):
            self._add("var", inner)
            return
        self._add("unknown", inner)
        if "$(" in inner or "`" in inner:
            self._add_body(inner, True)

    def _match_close(self, start: int, opener: str, closer: str) -> int:
        depth, i, quote = 0, start, ""
        while i < len(self.s):
            c = self.s[i]
            if c == self.escape and quote != "'":
                i += 1
            elif quote:
                quote = "" if c == quote else quote
            elif c in "'\"":
                quote = c
            elif c == opener:
                depth += 1
            elif c == closer:
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        raise ShellSyntaxError("括弧が閉じていません")

    def _redirect(self) -> None:
        """リダイレクト。直前の数字だけの語（2> の 2 など）はファイル番号として捨てる。"""
        if self.in_word and len(self.parts) == 1 and re.fullmatch(r"\d+|\*", self.parts[0].text):
            self.parts, self.in_word = [], False
        if self.s.startswith(("<(", ">("), self.i):
            end = self._match_close(self.i + 1, "(", ")")
            self._add("sub", self.s[self.i + 2:end])
            self.i = end + 1
            return
        self._flush()
        if self.s.startswith("<<", self.i) and not self.s.startswith("<<<", self.i) and not self.ps:
            self._start_heredoc()
            return
        dup = FD_DUP_RE.match(self.s, self.i)
        if dup:
            self.i = dup.end()
            return
        m = REDIRECT_RE.match(self.s, self.i)
        op = m.group(0) if m else ">"
        self.i += len(op)
        self.tokens.append(Token("redir", "<<<" if op == "<<<" else "<" if op in ("<", "<&") else ">"))

    def _start_heredoc(self) -> None:
        tabs = self.s.startswith("<<-", self.i)
        self.i += 3 if tabs else 2
        m = HEREDOC_RE.match(self.s, self.i)
        if not m:
            raise ShellSyntaxError("ヒアドキュメントの区切り語を解釈できません")
        literal = bool(m.group(1)) or "\\" in m.group(0)
        self.heredocs.append((len(self.tokens), m.group(2), literal, tabs))
        self.tokens.append(Token("heredoc", ""))
        self.i = m.end()

    def _read_heredocs(self) -> None:
        for index, delim, literal, tabs in self.heredocs:
            m = re.compile(("^\t*" if tabs else "^") + re.escape(delim) + r"\r?$", re.MULTILINE).search(self.s, self.i)
            if not m:
                raise ShellSyntaxError("ヒアドキュメントの終端がありません")
            body = self.s[self.i:m.start()]
            self.i = min(m.end() + 1, len(self.s))
            self._add_body(body, not literal)
            self.tokens[index] = Token("heredoc", body, tuple(self.parts))
            self.parts, self.in_word = [], False
        self.heredocs = []
