//! Strict WAL window planning and coverage validation.

pub(crate) const WINDOW_ENTRIES: u64 = 128;
pub(crate) const WINDOW_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn validated_cursor(
    cursor: Option<u64>,
    min: u64,
    head: u64,
) -> Result<u64, &'static str> {
    let from = cursor.unwrap_or(0);
    let readable_from = min.saturating_sub(1);
    if readable_from > head || from > head {
        return Err("invalid WAL cursor or manifest: cursor or retained floor ahead of head");
    }
    if from < readable_from {
        return Err("WAL retention gap: explicit reconciliation required");
    }
    Ok(from)
}

pub(crate) fn next_window(from: u64, head: u64) -> Option<(u64, u64)> {
    (from < head).then(|| (from + 1, from.saturating_add(WINDOW_ENTRIES).min(head)))
}

/// The manifest's committed segment ranges, not the numeric sequence space,
/// define coverage. A publisher may burn a sequence after an orphaned log PUT.
/// Ranges within a segment are dense; gaps between segments are legitimate.
pub(crate) fn validate_coverage(
    first: u64,
    last: u64,
    ranges: impl IntoIterator<Item = (u64, u64)>,
    seqs: impl IntoIterator<Item = u64>,
) -> Result<(), &'static str> {
    if first == 0 || first > last || last - first >= WINDOW_ENTRIES {
        return Err("invalid WAL window");
    }
    let mut previous = first - 1;
    let mut actual = seqs.into_iter();
    for (start, end) in ranges {
        if start == 0 || start > end {
            return Err("invalid WAL segment range");
        }
        if end < first || start > last {
            continue;
        }
        let start = start.max(first);
        let end = end.min(last);
        if start <= previous {
            return Err("overlapping or unordered WAL segment ranges");
        }
        for expected in start..=end {
            if actual.next() != Some(expected) {
                return Err("incomplete or unordered committed WAL coverage");
            }
        }
        previous = end;
    }
    if actual.next().is_some() {
        return Err("unexpected WAL entry outside committed segment ranges");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cold_and_existing_retention_gaps() {
        assert!(validated_cursor(None, 4, 10).is_err());
        assert!(validated_cursor(Some(2), 4, 10).is_err());
        assert_eq!(validated_cursor(Some(3), 4, 10), Ok(3));
        assert_eq!(validated_cursor(None, 1, 10), Ok(0));
    }

    #[test]
    fn rejects_ahead_and_invalid_manifest() {
        assert!(validated_cursor(Some(11), 1, 10).is_err());
        assert!(validated_cursor(None, 12, 10).is_err());
        assert_eq!(validated_cursor(None, 0, 0), Ok(0));
    }

    #[test]
    fn windows_are_bounded_and_do_not_overflow() {
        assert_eq!(next_window(0, 400), Some((1, 128)));
        assert_eq!(next_window(128, 400), Some((129, 256)));
        assert_eq!(next_window(384, 400), Some((385, 400)));
        assert_eq!(next_window(400, 400), None);
        assert_eq!(
            next_window(u64::MAX - 1, u64::MAX),
            Some((u64::MAX, u64::MAX))
        );
        assert_eq!(next_window(u64::MAX, u64::MAX), None);
    }

    #[test]
    fn committed_sparse_wal_can_contain_burned_slots() {
        // An orphan at sequence 5 is burned by the publisher; it was never committed.
        assert!(validate_coverage(4, 6, [(4, 4), (6, 6)], [4, 6]).is_ok());
    }

    #[test]
    fn exact_coverage_requires_every_committed_sequence() {
        assert!(validate_coverage(4, 6, [(4, 6)], [4, 5, 6]).is_ok());
        for seqs in [
            vec![],
            vec![4, 6],
            vec![4, 4, 5, 6],
            vec![5, 6],
            vec![4, 5, 6, 7],
            vec![6, 5, 4],
        ] {
            assert!(validate_coverage(4, 6, [(4, 6)], seqs).is_err());
        }
        assert!(validate_coverage(u64::MAX, u64::MAX, [(u64::MAX, u64::MAX)], [u64::MAX]).is_ok());
    }

    #[test]
    fn sparse_coverage_rejects_missing_duplicate_and_uncommitted_entries() {
        let ranges = [(4, 4), (6, 6)];
        for seqs in [vec![4], vec![6], vec![4, 4, 6], vec![4, 5, 6], vec![6, 4]] {
            assert!(validate_coverage(4, 6, ranges, seqs).is_err());
        }
        assert!(validate_coverage(4, 6, [(4, 5), (5, 6)], [4, 5, 6]).is_err());
        assert!(validate_coverage(4, 6, [(6, 6), (4, 4)], [6, 4]).is_err());
        assert!(validate_coverage(5, 5, ranges, []).is_ok());
        assert!(validate_coverage(5, 6, [(4, 7)], [5, 6]).is_ok());
        assert!(validate_coverage(1, 129, [(1, 129)], []).is_err());
    }
}
