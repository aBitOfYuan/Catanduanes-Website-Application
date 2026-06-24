<?php
// ========================================================================
// DATABASE CONFIGURATION VARIABLES
// ========================================================================

// The hostname or IP address of the database server. 
// 'localhost' or '127.0.0.1' means the database is hosted on the same server as this PHP script.
$host = 'localhost';

// The specific name of the database you want to connect to.
$dbname = 'catanduanes_db';

// The database username that has permissions to access the database.
// 'root' is the default superuser for local environments (like XAMPP or WAMP).
$username = 'root'; 

// The password for the database user. 
// It is commonly left blank in local development environments, but MUST be set for production.
$password = ''; 


// ========================================================================
// CONNECTION ATTEMPT AND ERROR HANDLING
// ========================================================================

// We use a try-catch block to gracefully handle potential connection errors.
// If an error occurs inside the 'try' block, the script immediately jumps to the 'catch' block.
try {
    // 1. Establish the connection using PHP Data Objects (PDO).
    // The first argument is the DSN (Data Source Name). It tells PDO which driver to use (mysql), 
    // where the server is (host=$host), and which database to select (dbname=$dbname).
    // The second and third arguments pass the login credentials.
    $pdo = new PDO("mysql:host=$host;dbname=$dbname", $username, $password);
    
    // 2. Configure PDO error handling.
    // By default, PDO might fail silently or just issue warnings. 
    // Setting ATTR_ERRMODE to ERRMODE_EXCEPTION forces PDO to throw a PDOException whenever a database error occurs.
    // This is crucial for catching bad queries or connection drops securely in the future.
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

} catch(PDOException $e) {
    // 3. Handle the error if the connection fails (e.g., wrong password, database offline).
    
    // Using json_encode() turns our PHP array into a JSON string.
    // This format is highly recommended if this script is being accessed via an API, AJAX, or frontend JavaScript (fetch/axios).
    // Using die() immediately terminates the script, ensuring no further code runs after a failed connection.
    //
    // SECURITY NOTE: We intentionally output a generic message ('Database Connection Failed') 
    // rather than the actual error ($e->getMessage()) to prevent leaking sensitive server details to users.
    die(json_encode([
        'status' => 'error', 
        'message' => 'Database Connection Failed'
    ]));
}
?>