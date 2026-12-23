CREATE DATABASE IF NOT EXISTS demo;
USE demo;

CREATE TABLE IF NOT EXISTS orders (
    id         BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id    BIGINT NOT NULL,
    amount     INT NOT NULL,
    status     VARCHAR(32) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO orders (user_id, amount, status) VALUES
    (1001, 4900, 'PAID'),
    (1002, 12800, 'SHIPPED'),
    (1003, 7500, 'PENDING');
