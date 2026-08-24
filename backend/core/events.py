"""
ThreatSense — App Lifecycle Events
"""
import logging
from db.session import engine
from db import models
from db import banking_models

logger = logging.getLogger("threatsense.events")

async def startup_handler():
    logger.info("ThreatSense starting up — initialising DB tables...")
    from db.session import engine
    from db.session import Base
    import db.models
    import db.banking_models
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("All DB tables ready.")
    logger.info("ThreatSense ready.")

async def shutdown_handler():
    logger.info("ThreatSense shutting down...")
    await engine.dispose()
