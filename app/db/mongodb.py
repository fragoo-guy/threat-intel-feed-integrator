import logging
import os
from typing import Any

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase

logger = logging.getLogger(__name__)


class MongoDBManager:
    client: AsyncIOMotorClient[Any] | None = None
    db: AsyncIOMotorDatabase[Any] | None = None
    _connect_failed: bool = False

    @classmethod
    def get_uri(cls) -> str:
        return os.getenv("MONGODB_URI", "mongodb://localhost:27017")

    @classmethod
    def get_db_name(cls) -> str:
        return os.getenv("MONGODB_DATABASE") or os.getenv("MONGODB_DB_NAME", "threat_intel")


    @classmethod
    def connect(cls) -> None:
        if cls.client is None and not cls._connect_failed:
            uri = cls.get_uri()
            try:
                cls.client = AsyncIOMotorClient(uri, serverSelectionTimeoutMS=5000)
                cls.db = cls.client[cls.get_db_name()]
            except Exception as exc:
                cls.client = None
                cls.db = None
                cls._connect_failed = True
                logger.warning("MongoDB client initialization failed; using fallback store: %s", exc)

    @classmethod
    def disconnect(cls) -> None:
        if cls.client is not None:
            cls.client.close()
        cls.client = None
        cls.db = None
        cls._connect_failed = False

    @classmethod
    def get_database(cls) -> AsyncIOMotorDatabase[Any] | None:
        if cls.db is None and not cls._connect_failed:
            cls.connect()
        return cls.db


def get_db() -> AsyncIOMotorDatabase[Any] | None:
    return MongoDBManager.get_database()
