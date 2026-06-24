<?php
// ========================================================================
// INITIALIZATION & HEADERS
// ========================================================================

// Start or resume an existing session. 
// This is required to use $_SESSION variables to keep users logged in.
session_start();

// CORS (Cross-Origin Resource Sharing) Header.
// The '*' allows requests from any domain. If you are moving to production, 
// you should change '*' to your actual frontend domain (e.g., 'https://mywebsite.com') for security.
header("Access-Control-Allow-Origin: *");

// Tells the frontend (browser/app) that the server will reply with JSON data, not HTML.
header("Content-Type: application/json; charset=UTF-8");

// Bring in the database connection logic from your other file.
// Using 'require' means the script will trigger a fatal error and stop if the file is missing.
require 'db_connect.php';

// ========================================================================
// CAPTURING INCOMING DATA & ROUTING
// ========================================================================

// Modern frontends (React, Vue, fetch API) often send data as a raw JSON string rather than standard form data.
// file_get_contents("php://input") grabs that raw string.
// json_decode() converts that JSON string into a usable PHP object ($data).
$data = json_decode(file_get_contents("php://input"));

// Look for an 'action' parameter in the URL (e.g., api.php?action=login).
// If it exists, assign it to $action. If not, default to an empty string.
$action = isset($_GET['action']) ? $_GET['action'] : '';


// ========================================================================
// ROUTE: REGISTER A NEW USER
// ========================================================================
if ($action === 'register') {
    
    // 1. Basic Validation: Ensure the critical fields aren't completely empty.
    if (!empty($data->name) && !empty($data->email) && !empty($data->password)) {
        try {
            // 2. Check for existing email to prevent duplicate accounts.
            // We use '?' placeholders (Prepared Statements) to prevent SQL Injection attacks.
            $stmt = $pdo->prepare("SELECT user_id FROM users WHERE email = ?");
            $stmt->execute([$data->email]);
            
            // If rowCount is greater than 0, the email is already in the database.
            if ($stmt->rowCount() > 0) {
                echo json_encode(['status' => 'error', 'message' => 'Email already registered.']);
                exit; // Stop executing the rest of the script.
            }

            // 3. Generate a RANDOM 8-DIGIT USER ID.
            // random_int is cryptographically secure and better than rand() for generating IDs.
            $random_user_id = random_int(10000000, 99999999);
            
            // 4. Hash the password.
            // NEVER store plain text passwords. PASSWORD_DEFAULT uses the strongest algorithm available 
            // in your current PHP version (usually bcrypt).
            $hashed_password = password_hash($data->password, PASSWORD_DEFAULT);
            
            // 5. Insert the new user into the database.
            $sql = "INSERT INTO users (user_id, full_name, dob, age, contact_number, email, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?)";
            $stmt = $pdo->prepare($sql);
            
            // Execute the query, mapping our variables to the '?' placeholders in exact order.
            if ($stmt->execute([$random_user_id, $data->name, $data->dob, $data->age, $data->contact, $data->email, $hashed_password])) {
                
                // 6. Log the user in immediately after successful registration.
                // ORIGINAL COMMENT: HINDI NA NATIN GAGAMITIN ANG lastInsertId() DAHIL TAYO NA ANG GUMAWA NG ID
                // (Translation: We won't use PDO::lastInsertId() because we manually generated the random user_id above).
                $_SESSION['user_id'] = $random_user_id; 
                $_SESSION['email'] = $data->email;
                $_SESSION['name'] = $data->name;
                
                // Reply to the frontend that registration was successful.
                echo json_encode(['status' => 'success', 'message' => 'Registration successful']);
            } else {
                // If the insert query fails for a non-exception reason.
                echo json_encode(['status' => 'error', 'message' => 'Registration failed.']);
            }
            
        } catch (PDOException $e) {
            // Catch database errors (e.g., missing columns, syntax errors) safely.
            // Note: In production, avoid showing $e->getMessage() to users to prevent leaking table structures.
            echo json_encode(['status' => 'error', 'message' => 'Database Error: ' . $e->getMessage()]);
        }
    } else {
        // Triggered if the frontend sent an incomplete payload.
        echo json_encode(['status' => 'error', 'message' => 'Missing required fields.']);
    }

// ========================================================================
// ROUTE: LOG IN AN EXISTING USER
// ========================================================================
} elseif ($action === 'login') {
    
    // Ensure both email and password were provided in the payload.
    if (!empty($data->email) && !empty($data->password)) {
        
        // 1. Look up the user by their email address.
        // We fetch the hashed password so we can compare it securely.
        $stmt = $pdo->prepare("SELECT user_id, full_name, password_hash FROM users WHERE email = ?");
        $stmt->execute([$data->email]);
        
        // Fetch the result as an associative array (e.g., $user['user_id']).
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        // 2. Verify the user exists AND the passwords match.
        // password_verify() safely compares the plain text input against the hashed string in the database.
        if ($user && password_verify($data->password, $user['password_hash'])) {
            
            // 3. Create the session variables to keep them logged in.
            $_SESSION['user_id'] = $user['user_id'];
            $_SESSION['email'] = $data->email;
            $_SESSION['name'] = $user['full_name'];
            
            // Return success and user data back to the frontend.
            echo json_encode(['status' => 'success', 'name' => $user['full_name'], 'email' => $data->email]);
        } else {
            // SECURITY NOTE: Keep the error message generic ("Invalid credentials") 
            // so attackers don't know if they guessed the right email but the wrong password.
            echo json_encode(['status' => 'error', 'message' => 'Invalid credentials.']);
        }
    } else {
        echo json_encode(['status' => 'error', 'message' => 'Email and password required.']);
    }

// ========================================================================
// ROUTE: LOG OUT
// ========================================================================
} elseif ($action === 'logout') {
    // Completely wipe all $_SESSION data on the server, effectively logging the user out.
    session_destroy();
    echo json_encode(['status' => 'success', 'message' => 'Logged out.']);
}
?>