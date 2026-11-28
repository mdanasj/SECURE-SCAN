-- DEMO: insecure database deployment script.
CREATE USER 'demo_user' IDENTIFIED BY 'admin12345';

-- DEMO: dynamic SQL execution.
CREATE PROCEDURE search_users(IN @name VARCHAR(100))
BEGIN
  EXEC('SELECT * FROM users WHERE name = ''' + @name + '''');
END;
