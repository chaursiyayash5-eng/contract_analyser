let mongoose = null;
let databaseReady = false;

try {
  mongoose = require("mongoose");
} catch (_error) {
  mongoose = null;
}

async function connectDatabase() {
  const mongoUri = process.env.MONGO_URI;

  if (!mongoose || !mongoUri) {
    databaseReady = false;
    return;
  }

  await mongoose.connect(mongoUri, {
    dbName: process.env.MONGO_DB_NAME || "contract_analyser",
  });

  databaseReady = true;
}

function isDatabaseReady() {
  return databaseReady;
}

function getMongoose() {
  return mongoose;
}

module.exports = {
  connectDatabase,
  getMongoose,
  isDatabaseReady,
};
