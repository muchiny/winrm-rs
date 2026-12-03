//! `xml_escape` is the single choke point protecting every outgoing envelope.
//! It must be *complete* (no raw markup character or illegal XML 1.0 character
//! survives) and *injective* on legal XML 1.0 characters (the original text is
//! recoverable once disallowed XML 1.0 characters are replaced with `U+FFFD`),
//! so the SOAP layer is neither injectable nor producing malformed XML 1.0.
#![no_main]

use libfuzzer_sys::fuzz_target;
use winrm_rs::__fuzz::xml_escape;

/// Whether `c` is a legal XML 1.0 character (W3C XML 1.0 §2.2).
const fn is_valid_xml_1_0_char(c: char) -> bool {
    !matches!(
        c,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{FFFE}'
            | '\u{FFFF}'
    )
}

/// Reverse of `xml_escape`. Returns `None` if the input contains an `&` that
/// does not start one of the five predefined entities.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let (c, len) = if rest.starts_with("&amp;") {
            ('&', 5)
        } else if rest.starts_with("&lt;") {
            ('<', 4)
        } else if rest.starts_with("&gt;") {
            ('>', 4)
        } else if rest.starts_with("&quot;") {
            ('"', 6)
        } else if rest.starts_with("&apos;") {
            ('\'', 6)
        } else {
            return None;
        };
        out.push(c);
        rest = &rest[len..];
    }
    out.push_str(rest);
    Some(out)
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let escaped = xml_escape(s);

    // Complete: no raw markup character or illegal XML 1.0 character survives.
    for c in ['<', '>', '"', '\''] {
        assert!(
            !escaped.contains(c),
            "xml_escape left a raw {c:?} in the output"
        );
    }
    assert!(
        escaped.chars().all(is_valid_xml_1_0_char),
        "xml_escape left an illegal XML 1.0 character in the output"
    );

    // Injective on legal XML 1.0 characters: disallowed characters become
    // U+FFFD, and every legal character round-trips cleanly.
    let expected: String = s
        .chars()
        .map(|c| {
            if is_valid_xml_1_0_char(c) {
                c
            } else {
                char::REPLACEMENT_CHARACTER
            }
        })
        .collect();
    assert_eq!(
        unescape(&escaped).as_deref(),
        Some(expected.as_str()),
        "xml_escape is not reversible on legal XML 1.0 characters"
    );

    // Idempotent under decode: escaping twice then decoding twice is identity.
    assert_eq!(
        unescape(&xml_escape(&escaped)).as_deref(),
        Some(escaped.as_str()),
        "double escaping is not stable"
    );
});
