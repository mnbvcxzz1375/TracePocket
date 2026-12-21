//! In-memory exact-tier posting representation with zero-overhead 128-ID page_min skip blocks.
//! The on-disk archive format for postings is unchanged; block minimum lengths are computed
//! in a single pass at load time from the already-decoded segment directory.
use crate::format::varint_decode_u64;

pub const BLOCK: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetSkipMode {
    Sequential,
    GlobalMin,
    ListMin,
    PageMin,
}

impl BudgetSkipMode {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "sequential" => Ok(Self::Sequential),
            "global_min" => Ok(Self::GlobalMin),
            "list_min" => Ok(Self::ListMin),
            "page_min" => Ok(Self::PageMin),
            other => Err(format!("unknown skip_mode: {}", other)),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum QueryListsResult<'a> {
    Empty,
    Lists(Vec<&'a List>),
    FallbackScan,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanTelemetry {
    pub ids_checked: usize,
    pub blocks_checked: usize,
    pub blocks_skipped: usize,
    pub early_stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    tokens: [u32; 3],
    width: u32,
}

impl Key {
    #[inline]
    fn new(tokens: &[u32]) -> Self {
        let mut key = Self {
            tokens: [0; 3],
            width: tokens.len() as u32,
        };
        key.tokens[..tokens.len()].copy_from_slice(tokens);
        key
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct List {
    pub start: u64,
    pub bytes: u32,
    pub count: u32,
    pub skip_start: u32,
    pub skip_count: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Skip {
    pub max: u64,
    pub start: u64,
    pub count: u32,
    /// Minimum segment token length within this <=128-ID block (fills prior 4B alignment hole).
    pub min_len: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ResidentPostings {
    rows: Vec<(Key, List)>,
    data: Vec<u8>,
    skips: Vec<Skip>,
    /// Compact (skip_start, list_min_len) for blocked lists only (sorted by skip_start).
    list_mins: Vec<(u32, u32)>,
    pub tier_keys: [usize; 3],
    pub tier_postings: [usize; 3],
    pub tier_serialized_bytes: [u64; 3],
}

#[inline]
fn put(mut value: u64, out: &mut Vec<u8>) {
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

impl ResidentPostings {
    pub fn reserve_tier(&mut self, width: usize, count: usize) -> Result<(), String> {
        self.rows.try_reserve_exact(count).map_err(|e| e.to_string())?;
        self.tier_keys[width - 1] = count;
        self.tier_serialized_bytes[width - 1] = 4;
        Ok(())
    }

    /// Decode the existing delta stream directly into the compressed arena while computing
    /// 128-ID block minimum segment lengths (`Skip.min_len`) and blocked-list minimums.
    pub fn read_list_with_lengths<F>(
        &mut self,
        tokens: &[u32],
        count: usize,
        source: &[u8],
        pos: &mut usize,
        serialized_start: usize,
        seg_len: F,
    ) -> Result<(), String>
    where
        F: Fn(u64) -> u32,
    {
        let start = self.data.len();
        let skip_start = self.skips.len();
        let count_u32 = u32::try_from(count).map_err(|_| "posting count overflow")?;
        let blocked = count >= BLOCK;
        let chunk = if blocked { BLOCK } else { count.max(1) };
        let mut previous = 0u64;
        let mut block_start = start;
        let mut block_min_len = u32::MAX;
        let mut list_min_len = u32::MAX;

        for i in 0..count {
            let delta = varint_decode_u64(source, pos)?;
            if i > 0 && delta == 0 {
                return Err("duplicate segment in exact posting".into());
            }
            let id = previous.checked_add(delta).ok_or("segment ID overflow")?;
            let slen = seg_len(id);
            if slen < list_min_len {
                list_min_len = slen;
            }
            if i % chunk == 0 {
                block_start = self.data.len();
                block_min_len = slen;
                put(id, &mut self.data);
            } else {
                if slen < block_min_len {
                    block_min_len = slen;
                }
                put(delta, &mut self.data);
            }
            previous = id;
            if blocked && ((i + 1) % chunk == 0 || i + 1 == count) {
                self.skips.push(Skip {
                    max: id,
                    start: block_start as u64,
                    count: ((i % chunk) + 1) as u32,
                    min_len: block_min_len,
                });
            }
        }
        let skip_count = u32::try_from(self.skips.len() - skip_start)
            .map_err(|_| "skip count overflow")?;
        let skip_start_u32 =
            u32::try_from(skip_start).map_err(|_| "skip offset overflow")?;
        if skip_count > 0 {
            self.list_mins.push((skip_start_u32, list_min_len));
        }
        let list = List {
            start: start as u64,
            bytes: u32::try_from(self.data.len() - start).map_err(|_| "posting byte overflow")?,
            count: count_u32,
            skip_start: skip_start_u32,
            skip_count,
        };
        self.rows.push((Key::new(tokens), list));
        self.tier_postings[tokens.len() - 1] += count;
        self.tier_serialized_bytes[tokens.len() - 1] += (*pos - serialized_start) as u64;
        Ok(())
    }

    pub fn read_list(
        &mut self,
        tokens: &[u32],
        count: usize,
        source: &[u8],
        pos: &mut usize,
        serialized_start: usize,
    ) -> Result<(), String> {
        self.read_list_with_lengths(tokens, count, source, pos, serialized_start, |_| 0)
    }

    pub fn finish(&mut self) -> Result<(), String> {
        self.rows.sort_unstable_by_key(|(key, _)| *key);
        if self.rows.windows(2).any(|p| p[0].0 == p[1].0) {
            return Err("duplicate exact posting key".into());
        }
        self.list_mins.sort_unstable_by_key(|(s, _)| *s);
        self.rows.shrink_to_fit();
        self.data.shrink_to_fit();
        self.skips.shrink_to_fit();
        self.list_mins.shrink_to_fit();
        Ok(())
    }

    #[inline]
    pub(crate) fn get(&self, tokens: &[u32]) -> Option<&List> {
        if tokens.is_empty() || tokens.len() > 3 {
            return None;
        }
        let key = Key::new(tokens);
        self.rows
            .binary_search_by_key(&key, |(k, _)| *k)
            .ok()
            .map(|i| &self.rows[i].1)
    }

    #[inline]
    pub(crate) fn list_min_len(&self, list: &List) -> u32 {
        if list.skip_count == 0 {
            return 0;
        }
        self.list_mins
            .binary_search_by_key(&list.skip_start, |(s, _)| *s)
            .ok()
            .map_or(0, |idx| self.list_mins[idx].1)
    }

    #[inline]
    pub(crate) fn skips_of(&self, list: &List) -> &[Skip] {
        &self.skips[list.skip_start as usize..(list.skip_start + list.skip_count) as usize]
    }

    pub fn has(&self, tokens: &[u32]) -> bool {
        self.get(tokens).is_some()
    }

    pub fn count(&self, tokens: &[u32]) -> usize {
        self.get(tokens).map_or(0, |r| r.count as usize)
    }

    #[inline]
    pub(crate) fn decode_into(&self, start: usize, count: usize, buf: &mut [u64; BLOCK]) -> usize {
        let mut pos = start;
        let mut previous = 0u64;
        for slot in buf.iter_mut().take(count) {
            previous += varint_decode_u64(&self.data, &mut pos).expect("validated posting");
            *slot = previous;
        }
        count
    }

    fn decode(&self, start: usize, count: usize) -> Vec<u64> {
        let mut pos = start;
        let mut previous = 0u64;
        let mut result = Vec::with_capacity(count);
        for _ in 0..count {
            previous += varint_decode_u64(&self.data, &mut pos).expect("validated posting");
            result.push(previous);
        }
        result
    }

    pub(crate) fn read_ref(&self, list: &List) -> Vec<u64> {
        if list.skip_count == 0 {
            return self.decode(list.start as usize, list.count as usize);
        }
        let mut result = Vec::with_capacity(list.count as usize);
        for block in self.skips_of(list) {
            result.extend(self.decode(block.start as usize, block.count as usize));
        }
        result
    }

    pub fn list(&self, tokens: &[u32]) -> Option<Vec<u64>> {
        self.get(tokens).map(|r| self.read_ref(r))
    }

    #[inline]
    pub(crate) fn contains(
        &self,
        list: &List,
        target: u64,
        cache: &mut Option<(usize, [u64; BLOCK], usize)>,
    ) -> bool {
        let (which, start, count) = if list.skip_count == 0 {
            (usize::MAX, list.start as usize, list.count as usize)
        } else {
            let skips = self.skips_of(list);
            let i = skips.partition_point(|b| b.max < target);
            if i == skips.len() {
                return false;
            }
            (i, skips[i].start as usize, skips[i].count as usize)
        };
        if cache.as_ref().is_none_or(|(i, _, _)| *i != which) {
            let mut buf = [0u64; BLOCK];
            let n = self.decode_into(start, count, &mut buf);
            *cache = Some((which, buf, n));
        }
        let (_, buf, n) = cache.as_ref().unwrap();
        buf[..*n].binary_search(&target).is_ok()
    }

    /// Collect candidate posting lists for a multi-token query under optional selective indexing.
    /// Returns `None` if any required unigram is absent (proving empty result).
    pub(crate) fn collect_query_lists(
        &self,
        q: &[u32],
        max_anchors: usize,
        selective: bool,
    ) -> Option<Vec<&List>> {
        if q.is_empty() {
            return None;
        }
        // In selective mode, 1-grams are 100% complete: any absent 1-gram proves empty result.
        if selective {
            for &t in q {
                if self.get(&[t]).is_none() {
                    return None;
                }
            }
        }
        let mut lists: Vec<&List> = Vec::new();
        let mut seen_starts: Vec<u64> = Vec::new();
        if q.len() >= 3 {
            for tri in q.windows(3) {
                if let Some(l) = self.get(tri) {
                    if !seen_starts.contains(&l.start) {
                        seen_starts.push(l.start);
                        lists.push(l);
                    }
                }
            }
        }
        if q.len() >= 2 {
            for bi in q.windows(2) {
                if let Some(l) = self.get(bi) {
                    if !seen_starts.contains(&l.start) {
                        seen_starts.push(l.start);
                        lists.push(l);
                    }
                }
            }
        }
        if selective || lists.is_empty() {
            for &t in q {
                if let Some(l) = self.get(&[t]) {
                    if !seen_starts.contains(&l.start) {
                        seen_starts.push(l.start);
                        lists.push(l);
                    }
                }
            }
        }
        if lists.is_empty() {
            return None;
        }
        lists.sort_by_key(|r| r.count);
        if max_anchors > 0 && lists.len() > max_anchors {
            lists.truncate(max_anchors);
        }
        Some(lists)
    }

    pub(crate) fn collect_query_lists_with_tiers(
        &self,
        q: &[u32],
        max_anchors: usize,
        has_1g: bool,
        has_complete_2g: bool,
        has_complete_3g: bool,
        selective: bool,
    ) -> QueryListsResult<'_> {
        if q.is_empty() {
            return QueryListsResult::Empty;
        }
        if has_1g {
            return match self.collect_query_lists(q, max_anchors, selective) {
                Some(v) => QueryListsResult::Lists(v),
                None => QueryListsResult::Empty,
            };
        }
        let mut lists: Vec<&List> = Vec::new();
        let mut seen_starts: Vec<u64> = Vec::new();
        if q.len() >= 3 && has_complete_3g {
            for tri in q.windows(3) {
                let Some(l) = self.get(tri) else {
                    return QueryListsResult::Empty;
                };
                if !seen_starts.contains(&l.start) {
                    seen_starts.push(l.start);
                    lists.push(l);
                }
            }
            if has_complete_2g {
                for bi in q.windows(2) {
                    if let Some(l) = self.get(bi) {
                        if !seen_starts.contains(&l.start) {
                            seen_starts.push(l.start);
                            lists.push(l);
                        }
                    }
                }
            }
        } else if q.len() >= 2 && has_complete_2g {
            for bi in q.windows(2) {
                let Some(l) = self.get(bi) else {
                    return QueryListsResult::Empty;
                };
                if !seen_starts.contains(&l.start) {
                    seen_starts.push(l.start);
                    lists.push(l);
                }
            }
            if q.len() >= 3 {
                for tri in q.windows(3) {
                    if let Some(l) = self.get(tri) {
                        if !seen_starts.contains(&l.start) {
                            seen_starts.push(l.start);
                            lists.push(l);
                        }
                    }
                }
            }
        } else {
            return QueryListsResult::FallbackScan;
        }
        if lists.is_empty() {
            return QueryListsResult::Empty;
        }
        lists.sort_by_key(|r| r.count);
        if max_anchors > 0 && lists.len() > max_anchors {
            lists.truncate(max_anchors);
        }
        QueryListsResult::Lists(lists)
    }

    pub fn candidates_with_tiers(
        &self,
        q: &[u32],
        max_anchors: usize,
        has_1g: bool,
        has_complete_2g: bool,
        has_complete_3g: bool,
        selective: bool,
    ) -> Option<Vec<u64>> {
        if q.is_empty() {
            return Some(Vec::new());
        }
        if q.len() == 1 {
            return if has_1g {
                Some(self.list(q).unwrap_or_default())
            } else {
                None
            };
        }
        if q.len() == 2 {
            if has_complete_2g || (!selective && self.has(q)) {
                return Some(self.list(q).unwrap_or_default());
            }
            if !has_1g {
                return None;
            }
        } else if q.len() == 3 {
            if has_complete_3g || self.has(q) {
                return Some(self.list(q).unwrap_or_default());
            }
        }
        let lists = match self.collect_query_lists_with_tiers(
            q,
            max_anchors,
            has_1g,
            has_complete_2g,
            has_complete_3g,
            selective,
        ) {
            QueryListsResult::Empty => return Some(Vec::new()),
            QueryListsResult::FallbackScan => return None,
            QueryListsResult::Lists(v) => v,
        };
        let mut candidates = self.read_ref(lists[0]);
        for list in lists.iter().skip(1) {
            let mut cache = None;
            candidates.retain(|&id| self.contains(list, id, &mut cache));
            if candidates.is_empty() {
                break;
            }
        }
        Some(candidates)
    }

    pub fn candidates(&self, q: &[u32], max_anchors: usize) -> Vec<u64> {
        self.candidates_with_selective(q, max_anchors, false)
    }

    pub fn candidates_with_selective(
        &self,
        q: &[u32],
        max_anchors: usize,
        selective: bool,
    ) -> Vec<u64> {
        if q.is_empty() {
            return vec![];
        }
        if q.len() == 1 {
            return self.list(q).unwrap_or_default();
        }
        if q.len() == 2 {
            if let Some(l) = self.list(q) {
                return l;
            }
            if !selective {
                return vec![];
            }
        } else if q.len() == 3 {
            if let Some(l) = self.list(q) {
                return l;
            }
        }
        let Some(lists) = self.collect_query_lists(q, max_anchors, selective) else {
            return vec![];
        };
        let mut candidates = self.read_ref(lists[0]);
        for list in lists.iter().skip(1) {
            let mut cache = None;
            candidates.retain(|&id| self.contains(list, id, &mut cache));
            if candidates.is_empty() {
                break;
            }
        }
        candidates
    }

    /// Zero-allocation, stack-buffered, budget-aware direct selection over a single exact posting list.
    /// Supports chronological ascending, recency descending, temporal cutoff (`max_sid`),
    /// and all 4 `BudgetSkipMode` ablation levels (`Sequential`, `GlobalMin`, `ListMin`, `PageMin`).
    pub fn select_direct_budgeted<F>(
        &self,
        tokens: &[u32],
        token_budget: usize,
        descending: bool,
        max_sid: Option<u64>,
        global_min_len: u32,
        skip_mode: BudgetSkipMode,
        seg_len: F,
    ) -> (Vec<u64>, usize, usize, ScanTelemetry)
    where
        F: Fn(u64) -> u32,
    {
        let mut tel = ScanTelemetry::default();
        if tokens.is_empty() || token_budget == 0 {
            return (Vec::new(), 0, 0, tel);
        }
        let Some(list) = self.get(tokens) else {
            return (Vec::new(), 0, 0, tel);
        };
        let total_cands = list.count as usize;
        let mut remaining = token_budget;
        let mut selected = Vec::new();
        let mut buf = [0u64; BLOCK];

        let list_min = self.list_min_len(list) as usize;
        let stop_floor: usize = match skip_mode {
            BudgetSkipMode::Sequential => 0,
            BudgetSkipMode::GlobalMin => {
                if global_min_len == u32::MAX {
                    0
                } else {
                    global_min_len as usize
                }
            }
            BudgetSkipMode::ListMin | BudgetSkipMode::PageMin => list_min,
        };

        if stop_floor > 0 && remaining < stop_floor {
            tel.early_stopped = true;
            return (selected, total_cands, 0, tel);
        }

        if list.skip_count == 0 {
            tel.blocks_checked += 1;
            let n = self.decode_into(list.start as usize, list.count as usize, &mut buf);
            if !descending {
                for &sid in &buf[..n] {
                    if let Some(cap) = max_sid {
                        if sid > cap {
                            break;
                        }
                    }
                    tel.ids_checked += 1;
                    let len = seg_len(sid) as usize;
                    if len <= remaining {
                        selected.push(sid);
                        remaining -= len;
                        if remaining == 0 || (stop_floor > 0 && remaining < stop_floor) {
                            tel.early_stopped = true;
                            break;
                        }
                    }
                }
            } else {
                for &sid in buf[..n].iter().rev() {
                    if let Some(cap) = max_sid {
                        if sid > cap {
                            continue;
                        }
                    }
                    tel.ids_checked += 1;
                    let len = seg_len(sid) as usize;
                    if len <= remaining {
                        selected.push(sid);
                        remaining -= len;
                        if remaining == 0 || (stop_floor > 0 && remaining < stop_floor) {
                            tel.early_stopped = true;
                            break;
                        }
                    }
                }
            }
            return (selected, total_cands, token_budget - remaining, tel);
        }

        let skips = self.skips_of(list);
        if !descending {
            for block in skips {
                tel.blocks_checked += 1;
                if skip_mode == BudgetSkipMode::PageMin && (block.min_len as usize) > remaining {
                    tel.blocks_skipped += 1;
                    continue;
                }
                let n = self.decode_into(block.start as usize, block.count as usize, &mut buf);
                if let Some(cap) = max_sid {
                    if n > 0 && buf[0] > cap {
                        break;
                    }
                }
                for &sid in &buf[..n] {
                    if let Some(cap) = max_sid {
                        if sid > cap {
                            return (selected, total_cands, token_budget - remaining, tel);
                        }
                    }
                    tel.ids_checked += 1;
                    let len = seg_len(sid) as usize;
                    if len <= remaining {
                        selected.push(sid);
                        remaining -= len;
                        if remaining == 0 || (stop_floor > 0 && remaining < stop_floor) {
                            tel.early_stopped = true;
                            return (selected, total_cands, token_budget - remaining, tel);
                        }
                    }
                }
            }
        } else {
            // Descending (recency-first): jump directly to the block containing `max_sid` if set.
            let last_blk_idx = if let Some(cap) = max_sid {
                let p = skips.partition_point(|b| b.max < cap);
                if p < skips.len() {
                    p
                } else {
                    skips.len() - 1
                }
            } else {
                skips.len() - 1
            };
            for block in skips[..=last_blk_idx].iter().rev() {
                tel.blocks_checked += 1;
                if skip_mode == BudgetSkipMode::PageMin && (block.min_len as usize) > remaining {
                    tel.blocks_skipped += 1;
                    continue;
                }
                let n = self.decode_into(block.start as usize, block.count as usize, &mut buf);
                for &sid in buf[..n].iter().rev() {
                    if let Some(cap) = max_sid {
                        if sid > cap {
                            continue;
                        }
                    }
                    tel.ids_checked += 1;
                    let len = seg_len(sid) as usize;
                    if len <= remaining {
                        selected.push(sid);
                        remaining -= len;
                        if remaining == 0 || (stop_floor > 0 && remaining < stop_floor) {
                            tel.early_stopped = true;
                            return (selected, total_cands, token_budget - remaining, tel);
                        }
                    }
                }
            }
        }
        (selected, total_cands, token_budget - remaining, tel)
    }

    pub fn stats(&self) -> serde_json::Value {
        serde_json::json!({
            "representation": "delta-varint arena, 128-ID page_min block skips, sorted key directory",
            "block_postings": BLOCK,
            "blocked_min_postings": BLOCK,
            "keys": self.rows.len(),
            "posting_entries": self.tier_postings.iter().sum::<usize>(),
            "encoded_bytes": self.data.len(),
            "encoded_capacity_bytes": self.data.capacity(),
            "skip_bytes": self.skips.len() * std::mem::size_of::<Skip>(),
            "skip_capacity_bytes": self.skips.capacity() * std::mem::size_of::<Skip>(),
            "skip_struct_bytes": std::mem::size_of::<Skip>(),
            "list_struct_bytes": std::mem::size_of::<List>(),
            "list_min_bytes": self.list_mins.len() * std::mem::size_of::<(u32, u32)>(),
            "directory_bytes": self.rows.len() * std::mem::size_of::<(Key, List)>(),
            "directory_capacity_bytes": self.rows.capacity() * std::mem::size_of::<(Key, List)>(),
            "posting_list_bytes_accounted": self.rows.iter().map(|(_, r)| u64::from(r.bytes)).sum::<u64>(),
            "note": "Skip.min_len fills prior 4B alignment padding (24B unchanged); zero extra disk bytes."
        })
    }
}
