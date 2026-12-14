//! Client IP extraction and IPv6 `/64` rate-limit key aggregation.
//!
//! Security audit AUTH-4 / AUTH-6 / AUTH-10:
//! * Prefer `x-viewer-ip` (stamped by CloudFront / ingress proxy), then the
//!   **last** hop in `x-forwarded-for` (nearest trusted proxy — never the
//!   client-spoofable first hop), then `x-real-ip`.
//! * Aggregate IPv6 addresses to their `/64` prefix so a single residential or
//!   cloud IPv6 allocation cannot rotate host bits for unlimited anonymous
//!   rate-limit buckets.

use std::net::{IpAddr, Ipv6Addr};

use axum::http::HeaderMap;

/// Extract the best-effort ingress client IP string from request headers.
///
/// Order: `x-viewer-ip` → last non-empty `x-forwarded-for` hop → `x-real-ip`.
pub fn extract_client_ip(headers: &HeaderMap) -> Option<String> {
    if let Some(viewer) = headers
        .get("x-viewer-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(viewer.to_string());
    }

    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').map(str::trim).find(|hop| !hop.is_empty()))
    {
        return Some(xff.to_string());
    }

    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Normalize a raw IP string into a rate-limit key:
/// * IPv4 (and IPv4-mapped IPv6 `::ffff:a.b.c.d`) → canonical IPv4 string
/// * IPv6 → `/64` network prefix (e.g. `2001:db8:abcd:12::/64`)
/// * Unparseable / absent → `"unknown"`
pub fn normalize_ip_for_rate_limit(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "unknown".to_string();
    };
    // Strip optional `[...]:port` or `a.b.c.d:port` wrappers if present.
    let candidate = if let Some(rest) = s.strip_prefix('[') {
        rest.split(']').next().unwrap_or(s)
    } else if s.matches(':').count() == 1 {
        s.split(':').next().unwrap_or(s)
    } else {
        s
    };

    match candidate.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let segs = v6.segments();
            let prefix = Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
        Err(_) => "unknown".to_string(),
    }
}

/// Extract and normalize the client IP from HTTP headers for rate-limit keys.
pub fn rate_limit_ip_key(headers: &HeaderMap) -> String {
    let raw = extract_client_ip(headers);
    normalize_ip_for_rate_limit(raw.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn prefers_x_viewer_ip_over_xff_and_real_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 2.2.2.2"),
        );
        headers.insert("x-real-ip", HeaderValue::from_static("3.3.3.3"));
        headers.insert("x-viewer-ip", HeaderValue::from_static("4.4.4.4"));
        assert_eq!(extract_client_ip(&headers).as_deref(), Some("4.4.4.4"));
        assert_eq!(rate_limit_ip_key(&headers), "4.4.4.4");
    }

    #[test]
    fn uses_last_xff_hop_not_spoofable_first() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.9"),
        );
        assert_eq!(extract_client_ip(&headers).as_deref(), Some("203.0.113.9"));
        assert_eq!(rate_limit_ip_key(&headers), "203.0.113.9");
    }

    #[test]
    fn aggregates_ipv6_to_slash_64() {
        assert_eq!(
            normalize_ip_for_rate_limit(Some("2001:db8:abcd:0012:dead:beef:1234:5678")),
            "2001:db8:abcd:12::/64"
        );
        assert_eq!(
            normalize_ip_for_rate_limit(Some("2001:db8:abcd:0012::1")),
            "2001:db8:abcd:12::/64"
        );
        assert_eq!(
            normalize_ip_for_rate_limit(Some("::ffff:203.0.113.7")),
            "203.0.113.7"
        );
    }

    #[test]
    fn missing_or_garbage_ip_falls_back_to_unknown() {
        assert_eq!(normalize_ip_for_rate_limit(None), "unknown");
        assert_eq!(normalize_ip_for_rate_limit(Some("not-an-ip")), "unknown");
    }
}
