"""Single place for every firewall threshold. Change numbers here, nowhere else."""

POLICY_VERSION = "acme-fw-1.0"

BLOCK_THRESHOLD = 70    # input risk >= this  -> block
REVIEW_THRESHOLD = 40   # input risk >= this  -> held for review

DOC_QUARANTINE_UNTRUSTED = 40  # retrieved sentence risk >= this -> removed (uploaded / unknown docs)
DOC_QUARANTINE_TRUSTED = 60    # same, for trusted (seeded) documents
