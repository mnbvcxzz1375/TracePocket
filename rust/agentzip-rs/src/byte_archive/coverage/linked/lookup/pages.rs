//! Compressed overflow directory. The common case keeps the flat index;
//! long suites retain only a bounded set of compressed names and locations.
//! No text from the log body is replicated and nothing here is persisted.
use super::{
    family, short_name, ByteArtifact, Entry, Outcome, QueryRequest, Source, TestDirectoryStats,
    TestIndex,
};

mod indirect;
type LabelOffset<'a> = &'a dyn Fn(&str) -> Option<u32>;

const ROWS: usize = 256;
const CAP: usize = 512 * 1024;
const MAX_VISITS: usize = 4;

// Deltas reset at each page. Relative references to the evidence vector keep
// a one-line result from storing its absolute line number three times.
#[derive(serde::Serialize, serde::Deserialize)]
enum Proof {
    P(u8, u8),
    F(u8, u8, u8, u8, u8),
}

type Coordinates = Vec<(i64, i64, u32)>;
type Row<S> = (S, Coordinates, Option<Proof>);

fn compress(entries: &[&Entry], offset: Option<LabelOffset<'_>>) -> Option<Box<[u8]>> {
    let mut previous = (0i64, 0i64);
    let mut packed: Vec<Row<&str>> = Vec::with_capacity(entries.len());
    for entry in entries {
        let position =
            |line| u8::try_from(entry.evidence.iter().position(|s| s.line == line)?).ok();
        let proof = match entry.outcome.as_ref() {
            Some(Outcome::Pass { identity, verdict }) => {
                Some(Proof::P(position(*identity)?, position(*verdict)?))
            }
            Some(Outcome::Failure {
                identity,
                verdict,
                header,
                reason,
                through,
            }) => Some(Proof::F(
                position(*identity)?,
                position(*verdict)?,
                position(*header)?,
                position(*reason)?,
                position(*through)?,
            )),
            None => None,
        };
        let coords = entry
            .evidence
            .iter()
            .map(|s| {
                let next = (i64::from(s.line), i64::from(s.start));
                let row = (next.0 - previous.0, next.1 - previous.1, s.end - s.start);
                previous = (next.0, i64::from(s.end));
                row
            })
            .collect();
        packed.push((&entry.name, coords, proof));
    }
    let mut alternate = None;
    let raw = if let Some(location) = offset {
        let mut refs = Vec::with_capacity(entries.len());
        for ((name, coords, proof), record) in packed.into_iter().zip(entries) {
            let name = indirect::Label::new(record, location(name)?)?;
            refs.push((name, coords, proof));
        }
        alternate = indirect::columns::encode(entries, &refs);
        serde_json::to_vec(&refs).ok()?
    } else {
        serde_json::to_vec(&packed).ok()?
    };
    if raw.len() > CAP {
        return None;
    }
    let encoded = zstd::bulk::compress(&raw, 1).ok()?;
    Some(
        alternate
            .filter(|s| s.len() < encoded.len())
            .unwrap_or(encoded)
            .into_boxed_slice(),
    )
}

fn unpack<S: serde::de::DeserializeOwned>(data: &[u8]) -> Option<Vec<(S, Entry)>> {
    let raw = zstd::bulk::decompress(data, CAP).ok()?;
    parse_rows(&raw)
}

fn parse_rows<S: serde::de::DeserializeOwned>(raw: &[u8]) -> Option<Vec<(S, Entry)>> {
    let rows: Vec<Row<S>> = serde_json::from_slice(raw).ok()?;
    if rows.len() > ROWS {
        return None;
    }
    let mut entries = Vec::with_capacity(rows.len());
    let mut previous = (0i64, 0i64);
    for (name, coords, proof) in rows {
        let mut evidence = Vec::with_capacity(coords.len());
        for (dl, db, size) in coords {
            let line = u32::try_from(previous.0.checked_add(dl)?).ok()?;
            let start = u32::try_from(previous.1.checked_add(db)?).ok()?;
            let end = start.checked_add(size)?;
            evidence.push(Source { line, start, end });
            previous = (i64::from(line), i64::from(end));
        }
        let line = |i: u8| evidence.get(usize::from(i)).map(|s| s.line);
        let outcome = match proof {
            Some(Proof::P(a, b)) => Some(Outcome::Pass {
                identity: line(a)?,
                verdict: line(b)?,
            }),
            Some(Proof::F(a, b, c, d, e)) => Some(Outcome::Failure {
                identity: line(a)?,
                verdict: line(b)?,
                header: line(c)?,
                reason: line(d)?,
                through: line(e)?,
            }),
            None => None,
        };
        entries.push((
            name,
            Entry {
                name: String::new(),
                evidence,
                outcome,
            },
        ));
    }
    Some(entries)
}

pub(super) struct Page {
    low: Box<str>,
    high: Box<str>,
    data: Box<[u8]>,
}

impl Page {
    fn entries(&self) -> Option<Vec<Entry>> {
        Some(
            unpack::<String>(&self.data)?
                .into_iter()
                .map(|(name, mut row)| {
                    row.name = name;
                    row
                })
                .collect(),
        )
    }
    pub(super) fn entries_from(&self, raw: &str, indirect: bool) -> Option<Vec<Entry>> {
        if !indirect {
            return self.entries();
        }
        indirect::decode(&self.data)?
            .into_iter()
            .map(|(label, mut row)| {
                row.name = raw.get(label.range(&row)?)?.into();
                Some(row)
            })
            .collect()
    }
    fn size(&self) -> usize {
        std::mem::size_of::<Self>() + self.low.len() + self.high.len() + self.data.len()
    }
    fn contains(&self, query: &str) -> bool {
        let key = short_name(query);
        let base = family(key);
        if query == base {
            // A bare name also matches parameterized siblings in other pages.
            family(&self.low) <= base && base <= family(&self.high)
        } else {
            let k = (base, key);
            (family(&self.low), self.low.as_ref()) <= k
                && k <= (family(&self.high), self.high.as_ref())
        }
    }
}

impl TestIndex {
    pub(super) fn pack(records: &[Entry], offset: Option<LabelOffset<'_>>) -> Option<Self> {
        let mut sorted: Vec<_> = records
            .iter()
            .map(|row| {
                let key = short_name(&row.name);
                ((family(key), key), row)
            })
            .collect();
        sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
        let mut remaining = CAP;
        let mut pages = Vec::new();
        for rows in sorted.chunks(ROWS) {
            let entries: Vec<_> = rows.iter().map(|(_, row)| *row).collect();
            let page = Page {
                low: short_name(&entries.first()?.name).into(),
                high: short_name(&entries.last()?.name).into(),
                data: compress(&entries, offset)?,
            };
            remaining = remaining.checked_sub(page.size())?;
            pages.push(page);
        }
        Some(Self {
            pages: pages.into_boxed_slice(),
            indirect: offset.is_some(),
            ..Self::default()
        })
    }

    // Some(empty) is deliberate on ambiguity, an over-wide range or a decode
    // failure. A prior match cannot be certified unique in any of those cases.
    pub(in crate::byte_archive) fn resolve(
        &self,
        art: &ByteArtifact,
        req: &QueryRequest,
        stats: &mut Option<TestDirectoryStats>,
    ) -> Option<Self> {
        if self.pages.is_empty() {
            return None;
        }
        let metrics = stats.insert(TestDirectoryStats {
            pages: self.pages.len(),
            pages_decoded: 0,
            stored_bytes: self.pages.iter().map(Page::size).sum(),
            name_reads: self.indirect.then_some(0),
            name_blocks: self.indirect.then_some(0),
        });
        let mut found = Self::default();
        if req.ignore_case || req.budget_bytes < 512 || !(4..=768).contains(&req.query.len()) {
            return Some(found);
        }
        let mut reader = indirect::Reader::new(art);
        for page in self.pages.iter().filter(|p| p.contains(&req.query)) {
            if metrics.pages_decoded >= MAX_VISITS {
                return Some(Self::default());
            }
            metrics.pages_decoded += 1;
            if self.indirect {
                let read = reader.narrow(page, &req.query, &mut found.flat);
                reader.record(metrics);
                if read.is_none() {
                    return Some(Self::default());
                }
                continue;
            }
            let Some(entries) = page.entries() else {
                return Some(Self::default());
            };
            for entry in entries {
                if entry.matches(&req.query) {
                    if !found.flat.is_empty() {
                        return Some(Self::default());
                    }
                    found.flat.push(entry);
                }
            }
        }
        Some(found)
    }
}
