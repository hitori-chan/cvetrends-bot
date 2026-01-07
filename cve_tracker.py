import pickle
import logging
from pathlib import Path
from typing import Set

logger = logging.getLogger(__name__)


class CVETracker:
    """Track sent CVEs to avoid duplicates using pickle for persistence."""

    def __init__(self, storage_file: str = "sent_cves.pkl"):
        self.storage_file = Path(storage_file)
        # Create parent directory if it doesn't exist
        self.storage_file.parent.mkdir(parents=True, exist_ok=True)
        self.sent_cves: Set[str] = self._load()

    def _load(self) -> Set[str]:
        """Load sent CVEs from pickle file."""
        if self.storage_file.exists():
            try:
                with open(self.storage_file, "rb") as f:
                    data = pickle.load(f)
                    logger.info(f"Loaded {len(data)} CVEs from {self.storage_file}")
                    return data
            except Exception as e:
                logger.error(f"Error loading CVE tracker: {e}")
                return set()
        return set()

    def _save(self) -> None:
        """Save sent CVEs to pickle file."""
        try:
            with open(self.storage_file, "wb") as f:
                pickle.dump(self.sent_cves, f)
            logger.debug(f"Saved {len(self.sent_cves)} CVEs to {self.storage_file}")
        except Exception as e:
            logger.error(f"Error saving CVE tracker: {e}")

    def is_sent(self, cve_id: str) -> bool:
        """Check if CVE has already been sent."""
        return cve_id in self.sent_cves

    def mark_sent(self, cve_id: str) -> None:
        """Mark CVE as sent and persist to disk."""
        if cve_id not in self.sent_cves:
            self.sent_cves.add(cve_id)
            self._save()
            logger.debug(f"Marked {cve_id} as sent")

    def get_count(self) -> int:
        """Get count of sent CVEs."""
        return len(self.sent_cves)
