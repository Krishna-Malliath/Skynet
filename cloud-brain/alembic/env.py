import os

from alembic import context
from sqlalchemy import create_engine

from gateway.models import Base

# Tests may inject the URL via Config.attributes["url"]; otherwise the env var (fail fast if unset).
url = context.config.attributes.get("url") or os.environ["SKYNET_DATABASE_URL"]

if context.is_offline_mode():
    context.configure(url=url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            context.configure(connection=conn, target_metadata=Base.metadata)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()
