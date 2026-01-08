import os
import logging
from datetime import datetime, timezone, timedelta
from telegram.ext import Application, ContextTypes
from telegram.constants import ParseMode

from config import RSS_FEED_URL, CHECK_INTERVAL, CVE_TRACKER_FILE, TELEGRAM_CHANNEL_ID, CVE_MAX_AGE_DAYS
from cve_tracker import CVETracker
from rss_parser import CVERSSParser

logger = logging.getLogger(__name__)


def is_cve_too_old(published_date: str) -> bool:
    """Check if CVE is older than CVE_MAX_AGE_DAYS."""
    try:
        cve_date = datetime.fromisoformat(published_date.replace("Z", "+00:00"))
        age_limit = datetime.now(timezone.utc) - timedelta(days=CVE_MAX_AGE_DAYS)
        return cve_date < age_limit
    except Exception as e:
        logger.warning(f"Error parsing date {published_date}: {e}")
        return False


async def check_and_send_cves(context: ContextTypes.DEFAULT_TYPE) -> None:
    """Check RSS feed for new CVEs and send to channel."""
    try:
        tracker: CVETracker = context.bot_data["tracker"]
        parser: CVERSSParser = context.bot_data["parser"]

        entries = parser.fetch_entries()

        new_cves = 0
        for cve_data in entries:
            cve_id = cve_data["cve_id"]

            if tracker.is_sent(cve_id):
                logger.debug(f"Skipping already sent CVE: {cve_id}")
                continue

            # Fetch CVE data from MITRE to check age
            mitre_data = await parser.fetch_cve_data(cve_id)

            # Check if CVE is too old
            if mitre_data.get("published") and is_cve_too_old(mitre_data["published"]):
                logger.info(f"Skipping old CVE: {cve_id} (published: {mitre_data['published'].split('T')[0]})")
                tracker.mark_sent(cve_id)
                continue

            message = parser.format_message_with_data(cve_data, mitre_data)

            try:
                await context.bot.send_message(
                    chat_id=TELEGRAM_CHANNEL_ID,
                    text=message,
                    parse_mode=ParseMode.HTML,
                    disable_web_page_preview=True,
                )
                tracker.mark_sent(cve_id)
                new_cves += 1
                logger.info(f"Sent CVE to channel: {cve_id}")

            except Exception as e:
                logger.error(f"Error sending CVE {cve_id}: {e}")

        logger.info(f"Sent {new_cves} new CVE(s) to channel" if new_cves > 0 else "No new CVEs to send")

    except Exception as e:
        logger.error(f"Error in check_and_send_cves: {e}", exc_info=True)


async def post_init(application: Application) -> None:
    """Initialize bot data after application starts."""
    logger.info("Initializing CVE tracker and RSS parser...")
    application.bot_data["tracker"] = CVETracker(CVE_TRACKER_FILE)
    application.bot_data["parser"] = CVERSSParser(RSS_FEED_URL)
    logger.info(f"Tracker initialized with {application.bot_data['tracker'].get_count()} sent CVEs")


def main() -> None:
    """Initialize and run the bot."""
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        raise ValueError("Please set TELEGRAM_BOT_TOKEN environment variable")

    if not TELEGRAM_CHANNEL_ID:
        raise ValueError("Please set TELEGRAM_CHANNEL_ID environment variable")

    # Build application
    app = Application.builder().token(token).post_init(post_init).build()

    # Schedule periodic CVE checks
    job_queue = app.job_queue
    job_queue.run_repeating(check_and_send_cves, interval=CHECK_INTERVAL, first=10)

    logger.info(f"Bot started. Checking RSS feed every {CHECK_INTERVAL} seconds...")
    logger.info(f"Sending CVEs to channel: {TELEGRAM_CHANNEL_ID}")
    logger.info(f"CVE age filter: discarding CVEs older than {CVE_MAX_AGE_DAYS} days")

    # Run the bot
    app.run_polling()


if __name__ == "__main__":
    main()
