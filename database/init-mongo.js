// Provision the application database user separately from the MongoDB root account.
const username = process.env.MONGO_APP_USERNAME;
const password = process.env.MONGO_APP_PASSWORD;

if (!username || !password || password.length < 32) {
  throw new Error("Set MONGO_APP_USERNAME and a unique MONGO_APP_PASSWORD of at least 32 characters.");
}

db.getSiblingDB("blacksignal").createUser({
  user: username,
  pwd: password,
  roles: [{ role: "readWrite", db: "blacksignal" }],
});
