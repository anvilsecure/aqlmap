import bcrypt
from arango import ArangoClient
from config import *

# Hardcoded test user accounts for each collection
INTERNAL_USERS = [
    {"username": "admin1", "password": "admin123", "role": "internal_admin"},
    {"username": "user1", "password": "user123", "role": "internal_user"},
]

EXTERNAL_USERS = [
    {"username": "admin2", "password": "admin456", "role": "external_admin"},
    {"username": "user2", "password": "user456", "role": "external_user"},
]

def init_db():
    """Initialize ArangoDB: create database, collections, and seed test users."""
    # Connect to ArangoDB and initialize system database
    client = ArangoClient(hosts=DB_HOST)
    sys_db = client.db("_system", username=DB_USERNAME, password=DB_PASSWORD)

    # Create target database if it doesn't exist
    if not sys_db.has_database(DB_NAME):
        sys_db.create_database(DB_NAME)

    # Access target database
    db = client.db(DB_NAME, username=DB_USERNAME, password=DB_PASSWORD)

    # Create users collections and seed test data
    for collection in [INTERNAL_USERS_COLLECTION, EXTERNAL_USERS_COLLECTION]:
        if not db.has_collection(collection):
            new_collection = db.create_collection(collection)
            print(f"Collection '{collection}' created.")
            
            # Populate user collections with hardcoded test accounts
            for user in (INTERNAL_USERS if collection == INTERNAL_USERS_COLLECTION else EXTERNAL_USERS):
                hashed = bcrypt.hashpw(user["password"].encode(), bcrypt.gensalt()).decode()
                new_collection.insert({
                    "username": user["username"],
                    "password": hashed,
                    "role": user["role"]
                })
                print(f"User '{user['username']}' created in {collection}.")

    # Other collections
    for collection in [TELEMETRY_COLLECTION, SPECIAL_CHARS_COLLECTION]:
        if not db.has_collection(collection):
            db.create_collection(collection)
            print(f"Collection '{collection}' created.")

    print("Database ready.")
