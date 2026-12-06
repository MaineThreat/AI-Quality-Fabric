"""Register (or update) the Trino database in Superset's metadata store.

Superset encrypts the stored password with SUPERSET_SECRET_KEY. TLS verification uses the platform CA."""

import json
import os
from urllib.parse import quote

from superset.app import create_app

app = create_app()
with app.app_context():
    from superset import db
    from superset.models.core import Database

    password = json.load(open(os.environ["TRINO_CREDENTIALS_FILE"]))["superset"]
    uri = f"trino://superset:{quote(password, safe='')}@trino:8443/lake"
    extra = {"engine_params": {"connect_args": {"http_scheme": "https", "verify": os.environ["TRINO_CA_FILE"],
                                                "source": "superset"}}}
    database = db.session.query(Database).filter_by(database_name="trino_lake").one_or_none()
    if database is None:
        database = Database(database_name="trino_lake")
    database.set_sqlalchemy_uri(uri)
    database.extra = json.dumps(extra)
    database.expose_in_sqllab = True
    db.session.add(database)
    db.session.commit()
    print("registered trino_lake (https, CA-verified, user=superset)")
