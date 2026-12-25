//! Satu-satunya encoder string JSON di Native Core.

/// Isi string JSON (tanpa tanda kutip) dengan semua karakter kontrol di-escape,
/// karena nama entri dan pesan berasal dari arsip yang tidak tepercaya.
pub fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_every_control_character() {
        assert_eq!(
            escape_json("a\u{1}\u{8}\u{7f}\u{9b}\"\\\n"),
            "a\\u0001\\u0008\\u007f\\u009b\\\"\\\\\\n"
        );
    }
}
