import feedparser
import logging
import httpx
import asyncio
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)


class CVERSSParser:
    """Parse CVE trending RSS feed from cvemon.intruder.io."""

    MAX_RETRIES = 5
    BASE_DELAY = 2
    CVSS_VERSIONS = ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]

    def __init__(self, rss_url: str):
        self.rss_url = rss_url

    def fetch_entries(self) -> List[Dict[str, Any]]:
        """Fetch and parse RSS feed entries."""
        try:
            logger.info(f"Fetching RSS feed from {self.rss_url}")
            feed = feedparser.parse(self.rss_url)

            if feed.bozo:
                logger.warning(f"Feed parsing warning: {feed.bozo_exception}")

            entries = [self._parse_entry(entry) for entry in feed.entries]
            entries = [e for e in entries if e is not None]

            logger.info(f"Fetched {len(entries)} CVE entries from RSS feed")
            return entries

        except Exception as e:
            logger.error(f"Error fetching RSS feed: {e}")
            return []

    def _parse_entry(self, entry: Any) -> Optional[Dict[str, Any]]:
        """Parse individual RSS entry into CVE data."""
        try:
            cve_id = self._extract_cve_id(entry)
            if not cve_id:
                logger.warning(f"Could not extract CVE ID from entry: {entry.get('title', 'Unknown')}")
                return None

            return {
                "cve_id": cve_id,
                "link": entry.get("link", ""),
                "description": entry.get("description", ""),
            }

        except Exception as e:
            logger.error(f"Error parsing RSS entry: {e}")
            return None

    def _extract_cve_id(self, entry: Any) -> Optional[str]:
        """Extract CVE ID from RSS entry."""
        title = entry.get("title", "").strip()
        if title.startswith("CVE-"):
            return title.split()[0]

        link = entry.get("link", "")
        if "/cves/CVE-" in link:
            return link.split("/cves/")[-1].split("/")[0]

        return None

    def _extract_cvss_score(self, metrics: List[Dict[str, Any]]) -> Optional[float]:
        """Extract CVSS score from metrics, preferring newer versions."""
        for version in self.CVSS_VERSIONS:
            for metric in metrics:
                if version in metric:
                    return metric[version].get("baseScore")
        return None

    async def fetch_cve_data(self, cve_id: str) -> Dict[str, Any]:
        """Fetch CVE data from MITRE API with exponential backoff retry."""
        url = f"https://cveawg.mitre.org/api/cve/{cve_id}"

        for attempt in range(self.MAX_RETRIES):
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    response = await client.get(url)
                    if response.status_code != 200:
                        logger.warning(f"Failed to fetch CVE data for {cve_id}: HTTP {response.status_code}")
                        return {}

                    data = response.json()
                    result = {}
                    containers = data.get("containers", {})

                    # Extract CVSS score from CNA first, then ADP as fallback
                    cna_metrics = containers.get("cna", {}).get("metrics", [])
                    cvss = self._extract_cvss_score(cna_metrics)

                    if not cvss:
                        # Try ADP metrics as fallback
                        adp_list = containers.get("adp", [])
                        for adp in adp_list:
                            adp_metrics = adp.get("metrics", [])
                            cvss = self._extract_cvss_score(adp_metrics)
                            if cvss:
                                break

                    if cvss:
                        result["cvss"] = cvss
                    else:
                        logger.warning(f"No CVSS score found for {cve_id}")

                    # Extract published date
                    date_published = data.get("cveMetadata", {}).get("datePublished")
                    if date_published:
                        result["published"] = date_published
                    else:
                        logger.warning(f"No published date found for {cve_id}")

                    return result

            except Exception as e:
                wait_time = self.BASE_DELAY**attempt
                if attempt < self.MAX_RETRIES - 1:
                    logger.warning(
                        f"Error fetching CVE data for {cve_id} (attempt {attempt + 1}/{self.MAX_RETRIES}): {e}. Retrying in {wait_time}s..."
                    )
                    await asyncio.sleep(wait_time)
                else:
                    logger.error(f"Failed to fetch CVE data for {cve_id} after {self.MAX_RETRIES} attempts: {e}")

        return {}

    def _clean_description(self, description: str) -> str:
        """Clean and format description from RSS feed."""
        if not description:
            return ""

        # Remove "Currently trending CVE - Hype Score: XX - " prefix
        if " - " in description:
            parts = description.split(" - ", 2)
            if len(parts) >= 3:
                return parts[2]
            else:
                return ""

        return description

    def format_message_with_data(self, cve_data: Dict[str, Any], mitre_data: Dict[str, Any]) -> str:
        """Format CVE data into Telegram message with pre-fetched MITRE data."""
        cve_id = cve_data["cve_id"]
        link = cve_data.get("link", "")

        # Build message parts
        msg_parts = [f'<b><a href="{link}">{cve_id}</a></b>' if link else f"<b>{cve_id}</b>"]

        if mitre_data.get("cvss"):
            msg_parts.append(f"\nCVSS: <b>{mitre_data['cvss']}</b>")

        if mitre_data.get("published"):
            published_date = mitre_data["published"].split("T")[0]
            msg_parts.append(f"\nPublished: {published_date}")

        description = self._clean_description(cve_data.get("description", ""))
        if description:
            msg_parts.append(f"\n{description}")

        return "".join(msg_parts)

    async def format_message(self, cve_data: Dict[str, Any]) -> str:
        """Format CVE data into Telegram message."""
        mitre_data = await self.fetch_cve_data(cve_data["cve_id"])
        return self.format_message_with_data(cve_data, mitre_data)
