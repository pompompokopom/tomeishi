// src/engine/web.rs
//! WebFetch の取得先の判定。メタデータの配布元は拒否し、ほかは確認する。

use crate::tr;
use super::gate::unreadable;
use super::labels::{NET_LOCAL, NET_URL};
use crate::common::{canonicalize_text, GateResult};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const UNREADABLE_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 0);
const ALIBABA_METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

/// 数値だけの部分。10進・8進・16進。
fn number(piece: &str) -> Option<Option<u64>> {
    if let Some(hex) = piece.strip_prefix("0x") {
        return hex.chars().all(|c| c.is_ascii_hexdigit()).then(|| u64::from_str_radix(if hex.is_empty() { "0" } else { hex }, 16).ok());
    }
    if piece.is_empty() || !piece.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let radix = if piece.len() > 1 && piece.starts_with('0') { 8 } else { 10 };
    Some(u64::from_str_radix(piece, radix).ok())
}

/// 省略形を含む IP アドレス。名前なら None。範囲外の数値は、接続先を判断できないのでメタデータの IP と同じ扱いにする。
fn host_address(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.split('%').next().unwrap_or("").parse() {
        return Some(ip);
    }
    let pieces: Vec<&str> = host.split('.').collect();
    if pieces.len() > 4 {
        return None;
    }
    let numbers: Vec<Option<u64>> = pieces.iter().map(|p| number(p)).collect::<Option<_>>()?;
    let total = numbers.iter().copied().collect::<Option<Vec<u64>>>().and_then(|n| {
        let (last, heads) = n.split_last()?;
        heads.iter().enumerate().try_fold(*last, |sum, (i, v)| v.checked_mul(1 << (24 - 8 * i))?.checked_add(sum))
    });
    Some(IpAddr::V4(total.and_then(|t| u32::try_from(t).ok()).map_or(UNREADABLE_IP, Ipv4Addr::from)))
}

/// URL を (スキーム, ホスト) に分ける。
fn split_url(url: &str) -> (String, String) {
    let clean: String = url.trim().chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let (scheme, rest) = clean.split_once(':').unwrap_or(("", &clean));
    let authority = rest.strip_prefix("//").and_then(|r| r.split(['/', '?', '#', '\\']).next()).unwrap_or("");
    let place = authority.rsplit('@').next().unwrap_or("");
    let host = match place.strip_prefix('[') {
        Some(inner) => inner.split(']').next().unwrap_or(""),
        None => place.split(':').next().unwrap_or(""),
    };
    (scheme.to_lowercase(), host.trim_end_matches('.').to_lowercase())
}

/// 取得先の URL を判定する。
pub fn check_webfetch(raw: &str) -> GateResult {
    let url = match canonicalize_text(raw) {
        Ok(url) => url,
        Err(message) => return unreadable(&message),
    };
    let (scheme, host) = split_url(&url);
    if scheme != "http" && scheme != "https" {
        return GateResult::deny(tr!("NET-06 許可されない WebFetch スキーム: {scheme} → http か https の URL を使う", "NET-06 WebFetch scheme not allowed: {scheme} → Use an http or https URL"));
    }
    if matches!(host.as_str(), "" | "metadata.google.internal" | "metadata" | "instance-data") {
        return GateResult::deny(tr!("NET-07 メタデータホストへの SSRF 遮断: {host} → 公開ページの URL を使う", "NET-07 Blocked SSRF to a metadata host: {host} → Use the URL of a public page"));
    }
    let Some(ip) = host_address(&host).map(|ip| ip.to_canonical()) else { return NET_URL.ask(&host) };
    let (metadata, local) = match ip {
        IpAddr::V4(v) => (v.is_link_local() || v == ALIBABA_METADATA, v.is_private() || v.is_loopback() || v.is_unspecified() || v.octets()[0] >= 240),
        IpAddr::V6(v) => (v.is_unicast_link_local() || v == AWS_METADATA_V6, v.is_loopback() || v.is_unspecified() || v.is_unique_local()),
    };
    if metadata {
        return GateResult::deny(tr!("NET-07 リンクローカル/メタデータIPへの SSRF 遮断: {host} → 公開ページの URL を使う", "NET-07 Blocked SSRF to a link-local or metadata IP: {host} → Use the URL of a public page"));
    }
    if local {
        return NET_LOCAL.ask(&host);
    }
    NET_URL.ask(&host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::Decision;

    #[test]
    fn metadata_addresses_are_denied() {
        for bad in ["http://169.254.169.254/", "http://0xa9fea9fe/", "http://2852039166", "http://0251.0376.0251.0376", "http://[::ffff:169.254.169.254]/", "http://metadata.google.internal.", "file:///etc", "http://99999999999/"] {
            assert_eq!(check_webfetch(bad).decision, Decision::Deny, "{bad}");
        }
        for asked in ["https://example.com/a", "http://127.0.0.1:8000", "http://10.1", "https://user@example.com"] {
            assert_eq!(check_webfetch(asked).decision, Decision::Ask, "{asked}");
        }
    }
}
