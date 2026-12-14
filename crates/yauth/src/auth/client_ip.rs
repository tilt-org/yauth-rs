//! Client IP extraction and IPv6 `/64` rate-limit key aggregation.
//!
//! Security audit AUTH-4 / AUTH-6 / AUTH-10 / ADMIN-13:
//! * Prefer `x-viewer-ip` (which **must** be overwritten or stripped by a
//!   trusted edge such as CloudFront / ingress proxy if used — otherwise
//!   clients can spoof it directly), then the **last** hop across all
//!   `x-forwarded-for` header lines (nearest trusted proxy — never the
//!   client-spoofable first header or first hop), then the last `x-real-ip`
//!   header.
//! * Aggregate IPv6 addresses to their `/64` prefix so a single residential or
//!   cloud IPv6 allocation cannot rotate host bits for unlimited anonymous
//!   rate-limit buckets.

use std::net::{IpAddr, Ipv6Addr};

use axum::http::HeaderMap;

/// Extract the best-effort ingress client IP string from request headers.
///
/// Order: last non-empty `x-viewer-ip` → last non-empty hop across all
/// `x-forwarded-for` header lines → last non-empty `x-real-ip`.
///
/// # Security note
///
/// `x-viewer-ip` takes precedence over `x-forwarded-for`. Deployments that
/// accept external traffic MUST ensure their trusted edge (for example,
/// CloudFront or an ingress load balancer) unconditionally overwrites or
/// strips incoming `x-viewer-ip` headers so untrusted clients cannot spoof it.
pub fn extract_client_ip(headers: &HeaderMap) -> Option<String> {
    if let Some(viewer) = headers
        .get_all("x-viewer-ip")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .rfind(|s| !s.is_empty())
    {
        return Some(viewer.to_string());
    }

    if let Some(xff) = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .rfind(|hop| !hop.is_empty())
    {
        return Some(xff.to_string());
    }

    headers
        .get_all("x-real-ip")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .rfind(|s| !s.is_empty())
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
    fn uses_last_xff_hop_across_multiple_header_lines() {
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 198.51.100.2"),
        );
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(extract_client_ip(&headers).as_deref(), Some("203.0.113.9"));
        assert_eq!(rate_limit_ip_key(&headers), "203.0.113.9");
    }

    #[test]
    fn uses_last_x_viewer_ip_when_multiple_headers_present() {
        let mut headers = HeaderMap::new();
        headers.append("x-viewer-ip", HeaderValue::from_static("198.51.100.1"));
        headers.append("x-viewer-ip", HeaderValue::from_static("203.0.113.42"));
        assert_eq!(extract_client_ip(&headers).as_deref(), Some("203.0.113.42"));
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
