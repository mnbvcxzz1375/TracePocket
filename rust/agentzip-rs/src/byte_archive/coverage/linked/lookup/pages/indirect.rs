//! Recovery for high-entropy labels. Keep the same page boundaries, store
//! relative name spans and compare actual archive bytes in sorted order.
//! Per-query scratch is released even for an ambiguous or interrupted read.
use super::{family, short_name, ByteArtifact, Entry, Page, TestDirectoryStats};
use crate::byte_archive::ByteSessionStore;
use std::collections::HashMap;
use std::ops::Range;

const MAX_LABELS: usize = 48;
const MAX_BLOCKS: usize = 32;

pub(super) mod columns;

pub(super) fn decode(data: &[u8]) -> Option<Vec<(Label, Entry)>> {
    let raw = zstd::bulk::decompress(data, super::CAP).ok()?;
    if raw.starts_with(columns::TAG) {
        columns::decode(&raw)
    } else {
        super::parse_rows(&raw)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Label(i64, u16);

fn base(record: &Entry) -> i64 {
    record.evidence.first().map_or(0, |p| i64::from(p.start))
}

impl Label {
    pub(super) fn new(row: &Entry, at: u32) -> Option<Self> {
        let n = row.name.len();
        if !(1..=768).contains(&n) {
            return None;
        }
        Some(Self(i64::from(at) - base(row), n as u16))
    }
    pub(super) fn range(&self, row: &Entry) -> Option<Range<usize>> {
        let start = usize::try_from(base(row).checked_add(self.0)?).ok()?;
        Some(start..start.checked_add(usize::from(self.1))?)
    }
}

pub(super) struct Reader<'a> {
    art: &'a ByteArtifact,
    cache: HashMap<u32, Vec<u8>>,
    probes: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(art: &'a ByteArtifact) -> Self {
        Self {
            art,
            cache: HashMap::new(),
            probes: 0,
        }
    }

    pub(super) fn record(&self, stats: &mut TestDirectoryStats) {
        stats.name_reads = Some(self.probes);
        stats.name_blocks = Some(self.cache.len());
    }

    fn read(&mut self, (label, row): &mut (Label, Entry)) -> Option<()> {
        if !row.name.is_empty() {
            return Some(());
        }
        if self.probes >= MAX_LABELS {
            return None;
        }
        self.probes += 1;
        let range = label.range(row)?;
        if range.end > self.art.meta.raw_bytes || range.is_empty() {
            return None;
        }
        let first = ByteSessionStore::seg_id_for_byte_offset(self.art, range.start) as usize;
        let mut buf = Vec::with_capacity(range.len());
        for seg in self.art.segments.get(first..)? {
            if seg.byte_start >= range.end {
                break;
            }
            if self.cache.len() >= MAX_BLOCKS && !self.cache.contains_key(&seg.block_id) {
                return None;
            }
            let block = match self.cache.entry(seg.block_id) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(self.art.decode_block(seg.block_id).ok()?)
                }
            };
            let offset = seg.offset_in_block as usize;
            let left = offset + range.start.saturating_sub(seg.byte_start);
            let right = offset + range.end.min(seg.byte_end).checked_sub(seg.byte_start)?;
            buf.extend_from_slice(block.get(left..right)?);
        }
        if buf.len() != range.len() {
            return None;
        }
        row.name = String::from_utf8(buf).ok()?;
        Some(())
    }

    // All aliases in a page have the same sort key. A request for an
    // unparameterized family spans the entire run of parameter variants.
    // Inspect every possible match; an exhausted budget is an abstention.
    pub(super) fn narrow(
        &mut self,
        page: &Page,
        query: &str,
        found: &mut Vec<Entry>,
    ) -> Option<()> {
        let mut rows = decode(&page.data)?;
        let leaf = short_name(query);
        let bare = query == family(leaf);
        let compare = |row: &Entry| {
            let name = short_name(&row.name);
            family(name).cmp(family(leaf)).then_with(|| {
                if bare {
                    std::cmp::Ordering::Equal
                } else {
                    name.cmp(leaf)
                }
            })
        };
        let (mut low, mut end) = (0, rows.len());
        while low < end {
            let at = low + (end - low) / 2;
            self.read(&mut rows[at])?;
            if compare(&rows[at].1).is_lt() {
                low = at + 1;
            } else {
                end = at;
            }
        }
        for mut row in rows.into_iter().skip(low) {
            self.read(&mut row)?;
            if !compare(&row.1).is_eq() {
                break;
            }
            if row.1.matches(query) {
                if !found.is_empty() {
                    return None;
                }
                found.push(row.1);
            }
        }
        Some(())
    }
}
