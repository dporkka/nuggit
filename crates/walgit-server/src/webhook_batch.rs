//! Bounded JSON-array framing for the webhook transport.

// Only serialized, nonempty JSON values may be passed to push. The caller
// owns serialization; this module owns brackets, separators and byte bounds.
pub(crate) struct JsonArrayBatch {
    limit: usize,
    body: Vec<u8>,
}

impl JsonArrayBatch {
    pub(crate) fn new(limit: usize) -> Result<Self, &'static str> {
        if limit < 3 {
            return Err("webhook batch limit is too small");
        }
        Ok(Self {
            limit,
            body: vec![b'['],
        })
    }

    // Return a completed previous body when this event would overflow it.
    // Never discard a pending body or accept an event that cannot fit alone.
    pub(crate) fn push(&mut self, event: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
        if event.is_empty() || event.len() > self.limit - 2 {
            return Err("single webhook event exceeds batch limit or is empty");
        }
        let mut previous = None;
        if self.body.len() > 1 {
            if self
                .body
                .len()
                .saturating_add(event.len())
                .saturating_add(2)
                > self.limit
            {
                let mut full = std::mem::replace(&mut self.body, vec![b'[']);
                full.push(b']');
                previous = Some(full);
            } else {
                self.body.push(b',');
            }
        }
        self.body.extend_from_slice(event);
        Ok(previous)
    }

    pub(crate) fn finish(mut self) -> Option<Vec<u8>> {
        if self.body.len() == 1 {
            return None;
        }
        self.body.push(b']');
        Some(self.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_limit_and_order() {
        let mut batch = JsonArrayBatch::new(9).unwrap();
        assert!(batch.push(b"123").unwrap().is_none());
        assert!(batch.push(b"456").unwrap().is_none());
        assert_eq!(batch.push(b"7").unwrap().unwrap(), b"[123,456]");
        assert_eq!(batch.finish().unwrap(), b"[7]");
    }

    #[test]
    fn escaped_and_multibyte_bytes_are_counted() {
        let mut batch = JsonArrayBatch::new(8).unwrap();
        assert!(batch.push("\"é\"".as_bytes()).unwrap().is_none());
        assert_eq!(batch.push(b"\"x\"").unwrap().unwrap(), "[\"é\"]".as_bytes());
        assert_eq!(batch.finish().unwrap(), b"[\"x\"]");
    }

    #[test]
    fn oversized_event_is_rejected_without_flushing_pending_body() {
        let mut batch = JsonArrayBatch::new(5).unwrap();
        batch.push(b"1").unwrap();
        assert!(batch.push(b"1234").is_err());
        assert_eq!(batch.finish().unwrap(), b"[1]");
    }

    #[test]
    fn empty_and_invalid_limits() {
        assert!(JsonArrayBatch::new(2).is_err());
        assert!(JsonArrayBatch::new(3).unwrap().finish().is_none());
        let mut batch = JsonArrayBatch::new(3).unwrap();
        assert!(batch.push(b"").is_err());
        assert!(batch.push(b"1").unwrap().is_none());
        assert_eq!(batch.finish().unwrap(), b"[1]");
    }

    #[test]
    fn retry_rebuilds_identical_bodies() {
        fn collect() -> Vec<Vec<u8>> {
            let mut batch = JsonArrayBatch::new(7).unwrap();
            let mut out = Vec::new();
            for event in [b"11", b"22", b"33", b"44", b"55"] {
                if let Some(body) = batch.push(event).unwrap() {
                    out.push(body);
                }
            }
            out.extend(batch.finish());
            out
        }
        assert_eq!(
            collect(),
            vec![b"[11,22]".to_vec(), b"[33,44]".to_vec(), b"[55]".to_vec()]
        );
        assert_eq!(collect(), collect());
    }
}
