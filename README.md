Setup your dev DB, I use Docker

```sh
docker run --name some-mysql -e MYSQL_ROOT_PASSWORD=my-secret-pw -d -p 3306:3306 mysql
```

Populate your DB

```sql
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE,
    name VARCHAR(100),
    password VARCHAR(255),
    deleted_at DATETIME DEFAULT NULL
);
```

Run with this commands
```sh
node index.js
```

The OpenAPI JSON you can import to Postman is `Rumahweb-openapi.json`
