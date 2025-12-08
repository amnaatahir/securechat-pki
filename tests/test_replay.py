# tests/test_replay.py
import os
from pathlib import Path
import json
import pytest

EVIDENCE_DIR = Path("tests/evidence")
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

class ReplayDetector:
    def __init__(self):
        self.seen = set()
    def check(self, seq: int) -> bool:
        """
        Return True if seq is new (accepted).
        Return False if seq is a replay (already seen).
        """
        if seq in self.seen:
            return False
        self.seen.add(seq)
        return True

def test_replay_detection():
    det = ReplayDetector()
    seqs = [1,2,3,2,4]
    results = []
    for s in seqs:
        ok = det.check(s)
        results.append({"seq": s, "accepted": ok})
    # Expect the second '2' to be rejected
    p = EVIDENCE_DIR / "replay_evidence.json"
    p.write_text(json.dumps(results, indent=2))
    assert results[0]["accepted"] is True
    assert results[1]["accepted"] is True
    assert results[2]["accepted"] is True
    assert results[3]["accepted"] is False  # replay detected
    assert results[4]["accepted"] is True
