//! Label-sorted rows often have random source order. When all outcomes
//! belong to single lines, transpose their fixed-width fields by byte so
//! the common high bytes and lengths stay adjacent for the compressor.
//! This is transient session metadata, never an on-disk archive format.
use super::super::{Outcome, Proof, Row, Source, ROWS};
use super::{Entry, Label};

pub(in super::super) const TAG: &[u8] = b"C1";
// u32 line, u32 source start, u32 line length, u16 relative name,
// u16 name length, and a one-byte outcome.
const WIDTH: usize = 17;

pub(in super::super) fn encode(entries: &[&Entry], refs: &[Row<Label>]) -> Option<Vec<u8>> {
    let n = entries.len();
    if n == 0 || n > ROWS || n != refs.len() {
        return None;
    }
    let mut body = vec![0; TAG.len() + n * WIDTH];
    body[..TAG.len()].copy_from_slice(TAG);
    for (i, (entry, (label, _, proof))) in entries.iter().zip(refs).enumerate() {
        let [s] = entry.evidence.as_slice() else {
            return None;
        };
        let status = match proof {
            Some(Proof::P(0, 0)) => 1,
            Some(Proof::F(0, 0, 0, 0, 0)) => 2,
            None => 0,
            _ => return None,
        };
        let end = s.end.checked_sub(s.start)?;
        let delta = u16::try_from(label.0).ok()?;
        if u32::from(delta) + u32::from(label.1) > end {
            return None;
        }
        let bytes = s
            .line
            .to_le_bytes()
            .into_iter()
            .chain(s.start.to_le_bytes())
            .chain(end.to_le_bytes())
            .chain(delta.to_le_bytes())
            .chain(label.1.to_le_bytes())
            .chain([status]);
        for (column, b) in bytes.enumerate() {
            body[TAG.len() + column * n + i] = b;
        }
    }
    zstd::bulk::compress(&body, 1).ok()
}

pub(super) fn decode(raw: &[u8]) -> Option<Vec<(Label, Entry)>> {
    let body = raw.strip_prefix(TAG)?;
    let n = body.len() / WIDTH;
    if !(1..=ROWS).contains(&n) || body.len() != n * WIDTH {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let b = |col: usize| body[col * n + i];
        let u32_at = |c| u32::from_le_bytes([b(c), b(c + 1), b(c + 2), b(c + 3)]);
        let u16_at = |c| u16::from_le_bytes([b(c), b(c + 1)]);
        let line = u32_at(0);
        let start = u32_at(4);
        let size = u32_at(8);
        let offset = u16_at(12);
        let len = u16_at(14);
        let end = start.checked_add(size)?;
        if line == 0 || !(1..=768).contains(&len) || u32::from(offset) + u32::from(len) > size {
            return None;
        }
        let outcome = match b(16) {
            0 => None,
            1 => Some(Outcome::Pass {
                identity: line,
                verdict: line,
            }),
            2 => Some(Outcome::Failure {
                identity: line,
                verdict: line,
                header: line,
                reason: line,
                through: line,
            }),
            _ => return None,
        };
        out.push((
            Label(i64::from(offset), len),
            Entry {
                name: String::new(),
                evidence: vec![Source { line, start, end }],
                outcome,
            },
        ));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_or_inconsistent_column_records_are_not_decisions() {
        assert!(decode(b"C1").is_none());
        assert!(decode(b"C1bad").is_none());
        let mut body = TAG.to_vec();
        body.extend([0; WIDTH]);
        assert!(decode(&body).is_none());
        body[TAG.len()] = 1;
        body[TAG.len() + 8] = 4;
        body[TAG.len() + 14] = 4;
        body[TAG.len() + 16] = 3;
        assert!(decode(&body).is_none());
        body[TAG.len() + 16] = 1;
        assert!(decode(&body).is_some());
        body[TAG.len() + 12] = 1;
        assert!(decode(&body).is_none());
    }
}
