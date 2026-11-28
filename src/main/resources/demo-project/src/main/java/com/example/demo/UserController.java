package com.example.demo;

import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.Statement;

public class UserController {

    // DEMO: hardcoded credential - intentionally vulnerable.
    private static final String DB_PASSWORD = "admin12345";

    public void findUser(Connection connection, String username) throws Exception {
        // DEMO: SQL injection through string concatenation.
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        Statement statement = connection.createStatement();
        statement.executeQuery(sql);
    }

    public String hashPassword(String password) throws Exception {
        // DEMO: MD5 is not a password hashing algorithm.
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return new String(digest.digest(password.getBytes()));
    }
}
