package audit

// ProjectionHead computes the existing audit-chain format for a bounded,
// independently numbered in-memory projection. It does not attest that the
// input came from the original audit log, and it never reads that log.
func ProjectionHead(entries []Entry) (string, bool) {
	if len(entries) > 1024 {
		return "", false
	}
	head := genesis
	for i, e := range entries {
		detail, err := canonicalDetail(e.Detail)
		if err != nil {
			return "", false
		}
		e.Seq, e.PrevHash = int64(i+1), head
		head = hashEntry(e, detail)
	}
	return head, true
}
