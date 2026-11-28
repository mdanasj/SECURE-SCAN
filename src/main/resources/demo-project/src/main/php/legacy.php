<?php
// DEMO: intentionally vulnerable PHP sample.
$password = "admin12345";
$sql = "SELECT * FROM users WHERE name = '" . $_GET['name'] . "'";

echo $_GET['name'];
$data = unserialize($_COOKIE['profile']);
shell_exec("ping -c 1 " . $_GET['host']);
?>
