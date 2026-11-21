import os

from alembic import context
from sqlalchemy import create_engine

from gateway.models import Base

url = os.environ["SKYNET_DATABASE_URL"]  # KeyError = fail fast if unset

if context.is_offline_mode():
    context.configure(url=url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    with create_engine(url).connect() as conn:
        context.configure(connection=conn, target_metadata=Base.metadata)
        with context.begin_transaction():
            context.run_migrations()
