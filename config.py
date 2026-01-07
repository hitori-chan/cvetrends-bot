import logging
import os

# Logging
logging.basicConfig(format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO)
logger = logging.getLogger(__name__)

# Suppress noisy logs from dependencies
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

# CVE RSS Configuration
RSS_FEED_URL = "https://cvemon.intruder.io/rss/cvetrends/latest"
CHECK_INTERVAL = 300  # 5 minutes in seconds
CVE_TRACKER_FILE = "data/sent_cves.pkl"

# Telegram Channel Configuration
# Set via environment variable: TELEGRAM_CHANNEL_ID (e.g., @channelname or -1001234567890)
TELEGRAM_CHANNEL_ID = os.getenv("TELEGRAM_CHANNEL_ID")
if not TELEGRAM_CHANNEL_ID:
    logger.warning("TELEGRAM_CHANNEL_ID not set. Bot will not send messages.")
