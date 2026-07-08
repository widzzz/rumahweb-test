const mysql = require("mysql2/promise");

const db = mysql.createPool({
    host: "localhost",
    user: "root",
    password: "my-secret-pw",
    database: "testdb"
});

module.exports = db;
