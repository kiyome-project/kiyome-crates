//! `?pretty`: JSON as Go indents it.

/// `json` (valid, minimized or not) indented by 4 spaces, with a trailing
/// newline; strings and key order are kept as they are, and empty
/// containers stay `[]` and `{}`.
///
/// `None` when that would be longer than `max`: the caller then sends
/// `json` as it is. Each line has 4 spaces for each level, so without a
/// limit 64 KiB of nested brackets, which are valid JSON, become 4 GB. The
/// buffer never gets larger than `max`.
///
/// Bytes that are no JSON give some output or `None`, without a panic.
#[must_use]
pub fn indent(json: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out = Capped {
        text: Vec::with_capacity(json.len().saturating_mul(2).min(max)),
        max,
    };
    write(json, &mut out)?;
    Some(out.text)
}

/// Text of at most `max` bytes, whose buffer has at most `max` too.
struct Capped {
    text: Vec<u8>,
    max: usize,
}

impl Capped {
    /// Appends `bytes` and `spaces` spaces, if they fit.
    fn push(&mut self, bytes: &[u8], spaces: usize) -> Option<()> {
        let len = self.text.len();
        let left = self.max.checked_sub(len)?;
        let more = bytes.len().checked_add(spaces).filter(|n| *n <= left)?;
        if more > self.text.capacity().saturating_sub(len) {
            // Twice as much, as `Vec` does, but never past `max`.
            self.text.reserve_exact(len.max(more).min(left));
        }
        self.text.extend_from_slice(bytes);
        self.text.extend(std::iter::repeat_n(b' ', spaces));
        Some(())
    }
}

fn write(json: &[u8], out: &mut Capped) -> Option<()> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut bytes = json.iter().copied().peekable();
    while let Some(b) = bytes.next() {
        if in_string {
            out.push(&[b], 0)?;
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                out.push(&[b], 0)?;
            }
            b'{' | b'[' => {
                let close = if b == b'{' { b'}' } else { b']' };
                if bytes.peek() == Some(&close) {
                    // An empty container stays on one line.
                    out.push(&[b, close], 0)?;
                    bytes.next();
                } else {
                    depth += 1;
                    out.push(&[b, b'\n'], depth * 4)?;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                out.push(b"\n", depth * 4)?;
                out.push(&[b], 0)?;
            }
            b',' => out.push(b",\n", depth * 4)?,
            b':' => out.push(b": ", 0)?,
            b if b.is_ascii_whitespace() => {}
            b => out.push(&[b], 0)?,
        }
    }
    out.push(b"\n", 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: API-004, ARC-6 (nested brackets are valid JSON, and would take 4 GB)
    #[test]
    fn output_past_the_limit_is_given_up_within_it() {
        let nested = ["[".repeat(32 << 10), "]".repeat(32 << 10)].concat();
        let max = 1 << 20;
        assert_eq!(indent(nested.as_bytes(), max), None);
        for start in [0, 100_000] {
            let mut out = Capped {
                text: Vec::with_capacity(start),
                max,
            };
            assert_eq!(write(nested.as_bytes(), &mut out), None);
            assert!(out.text.capacity() <= max, "{}", out.text.capacity());
        }
    }
}
