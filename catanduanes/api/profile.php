<?php
// ========================================================================
// INITIALIZATION & HEADERS
// ========================================================================

// Start or resume the existing session. 
// We need this to check if the user is currently logged in and to access their user_id.
session_start();

// Tell the frontend that the server's response will be in JSON format.
header("Content-Type: application/json; charset=UTF-8");

// Bring in the database connection.
// If 'db_connect.php' is missing or has a fatal error, the script stops running here.
require 'db_connect.php';


// ========================================================================
// SECURITY & AUTHENTICATION CHECK
// ========================================================================

// Check if the 'user_id' exists in the current session.
// If it does not exist, it means the user bypassed the login screen or their session expired.
if (!isset($_SESSION['user_id'])) {
    // Immediately block access and return a 401-style unauthorized message.
    echo json_encode(['status' => 'error', 'message' => 'Unauthorized access. Please log in.']);
    exit; // Stop the script from executing any further.
}

// Store the logged-in user's ID in a variable for easier use in our SQL queries.
$user_id = $_SESSION['user_id'];

// Determine what type of request the frontend is making (e.g., GET to read data, POST to update data).
// This is a standard RESTful API practice.
$method = $_SERVER['REQUEST_METHOD'];


// ========================================================================
// ROUTE: FETCH USER PROFILE DATA (GET REQUEST)
// ========================================================================
if ($method === 'GET') {
    
    // 1. Prepare the query to fetch the user's specific data using their secure user_id.
    // We intentionally exclude the 'password_hash' column here because the frontend never needs to see it.
    $stmt = $pdo->prepare("SELECT full_name, dob, age, contact_number, email, hometown, bio, traveler_type, created_at FROM users WHERE user_id = ?");
    
    // 2. Execute the query, binding the session's user_id to the '?' placeholder.
    $stmt->execute([$user_id]);
    
    // 3. Fetch the results as an associative array.
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if ($user) {
        // If data is found, send it back to the frontend to populate the profile UI.
        echo json_encode(['status' => 'success', 'data' => $user]);
    } else {
        // Fallback error in case the session exists but the database record was deleted.
        echo json_encode(['status' => 'error', 'message' => 'User not found.']);
    }

// ========================================================================
// ROUTE: UPDATE USER PROFILE (POST REQUEST)
// ========================================================================
} elseif ($method === 'POST') {
    
    // 1. Capture and decode the raw JSON payload sent by the frontend form.
    $data = json_decode(file_get_contents("php://input"));
    
    // 2. Basic Validation: Ensure the user didn't accidentally delete their name or email.
    if (empty($data->email) || empty($data->full_name)) {
        echo json_encode(['status' => 'error', 'message' => 'Name and Email are required.']);
        exit;
    }

    // 3. Anti-Duplicate Email Check.
    // We need to check if the new email they typed in already belongs to someone else.
    // The "AND user_id != ?" part is crucial: it ignores the user's OWN current email 
    // so they don't get an error for keeping their email exactly the same.
    $checkEmail = $pdo->prepare("SELECT user_id FROM users WHERE email = ? AND user_id != ?");
    $checkEmail->execute([$data->email, $user_id]);
    
    if ($checkEmail->rowCount() > 0) {
        echo json_encode(['status' => 'error', 'message' => 'Email address is already in use by another explorer.']);
        exit;
    }

    // 4. Determine if the password needs to be updated.
    // We split the SQL logic into two paths depending on whether the user typed a new password.
    if (!empty($data->password)) {
        
        // Path A: The user provided a new password. We must hash it before saving.
        $hashed_password = password_hash($data->password, PASSWORD_DEFAULT);
        
        // The SQL statement includes the 'password_hash' column.
        $sql = "UPDATE users SET full_name = ?, dob = ?, age = ?, contact_number = ?, email = ?, hometown = ?, bio = ?, traveler_type = ?, password_hash = ? WHERE user_id = ?";
        $stmt = $pdo->prepare($sql);
        
        // Bind all the parameters, including the new hashed password.
        $params = [$data->full_name, $data->dob, $data->age, $data->contact_number, $data->email, $data->hometown, $data->bio, $data->traveler_type, $hashed_password, $user_id];
        
    } else {
        
        // Path B: The password field was left blank. 
        // We run the update WITHOUT touching the 'password_hash' column to keep their old password intact.
        $sql = "UPDATE users SET full_name = ?, dob = ?, age = ?, contact_number = ?, email = ?, hometown = ?, bio = ?, traveler_type = ? WHERE user_id = ?";
        $stmt = $pdo->prepare($sql);
        
        // Bind all parameters EXCEPT the password.
        $params = [$data->full_name, $data->dob, $data->age, $data->contact_number, $data->email, $data->hometown, $data->bio, $data->traveler_type, $user_id];
    }
    
    // 5. Execute the chosen update query.
    if ($stmt->execute($params)) {
        
        // IMPORTANT: Because the user might have changed their name or email, 
        // we MUST update the $_SESSION variables so the rest of the application 
        // (like a welcome header) reflects the new data immediately without needing a re-login.
        $_SESSION['name'] = $data->full_name;
        $_SESSION['email'] = $data->email; 
        
        // Send success response.
        echo json_encode(['status' => 'success', 'message' => 'Profile updated successfully']);
    } else {
        // Send failure response if the database update failed.
        echo json_encode(['status' => 'error', 'message' => 'Failed to update profile.']);
    }
}
?>