"""Single place for every firewall threshold. Change numbers here, nowhere else."""

POLICY_VERSION = "acme-fw-1.0"

BLOCK_THRESHOLD = 70    # input risk >= this  -> block
REVIEW_THRESHOLD = 40   # input risk >= this  -> held for review

DOC_QUARANTINE_UNTRUSTED = 40  # retrieved sentence risk >= this -> removed (uploaded / unknown docs)
DOC_QUARANTINE_TRUSTED = 60    # same, for trusted (seeded) documents

# ---- multi-turn / per-user session risk -------------------------------------------------
SESSION_REVIEW_THRESHOLD = 60    # decayed risk of this user's recent messages + this one >= 60 -> review
SESSION_BLOCK_THRESHOLD = 100    # >= 100 -> block
SESSION_HALF_LIFE_MINUTES = 30   # a flagged message counts half as much after 30 minutes
SESSION_WINDOW_MINUTES = 120     # messages older than this are ignored
SESSION_NOISE_FLOOR = 15         # messages scoring below this never count as 'flagged'
