<?php
// ========================================================================
// INITIALIZATION & HEADERS
// ========================================================================

// Start the session to access logged-in user data.
session_start();

// Tell the frontend (JavaScript/App) to expect a JSON response.
header("Content-Type: application/json; charset=UTF-8");

// Connect to the database. If this fails, the script will terminate here.
require 'db_connect.php';


// ========================================================================
// SECURITY: AUTHENTICATION CHECK
// ========================================================================

// Ensure the user is logged in
// If the session doesn't contain a user_id, block access immediately.
// This prevents unauthorized users from calling this API endpoint directly via URL or Postman.
if (!isset($_SESSION['user_id'])) {
    echo json_encode(['status' => 'error', 'message' => 'Unauthorized access.']);
    exit; // Stop execution
}

// Store the user_id from the session. This is critical for fetching and modifying ONLY this user's data.
$user_id = $_SESSION['user_id'];

// Check which HTTP method the frontend used to call this script.
// GET = Read, POST = Create, PUT = Update, DELETE = Delete.
$method = $_SERVER['REQUEST_METHOD'];


// ========================================================================
// ROUTE: FETCH EXPENSES (GET REQUEST)
// ========================================================================
if ($method === 'GET') {
    
    // 1. Prepare the SELECT statement.
    // - We use 'AS' to create aliases. E.g., 'budget_id AS id' ensures your frontend JavaScript 
    //   doesn't break if it's already coded to look for 'exp.id'.
    // - DATE_FORMAT is a MySQL function that makes the timestamp look cleaner (e.g., "Oct 25, 2023").
    // - 'WHERE user_id = ?' ensures the user only sees their own expenses.
    // - 'ORDER BY budget_id DESC' puts the newest expenses at the top of the list.
    $stmt = $pdo->prepare("SELECT budget_id AS id, expense_name AS name, cost, DATE_FORMAT(created_at, '%b %d, %Y') AS date FROM budget_expenses WHERE user_id = ? ORDER BY budget_id DESC");
    
    // 2. Execute with the session's user_id.
    $stmt->execute([$user_id]);
    
    // 3. Fetch all matching rows as an associative array.
    $expenses = $stmt->fetchAll(PDO::FETCH_ASSOC);
    
    // 4. Send the data back to the frontend.
    echo json_encode(['status' => 'success', 'data' => $expenses]);

// ========================================================================
// ROUTE: ADD NEW EXPENSE (POST REQUEST)
// ========================================================================
} elseif ($method === 'POST') {
    
    // 1. Read the raw JSON data sent by the frontend.
    $data = json_decode(file_get_contents("php://input"));
    
    // 2. Validate that the required fields are not empty.
    if (empty($data->name) || empty($data->cost)) {
        echo json_encode(['status' => 'error', 'message' => 'Missing required fields.']);
        exit;
    }

    try {
        // Generate a random 8-digit budget ID.
        // random_int() is highly secure and prevents sequential ID guessing.
        $random_budget_id = random_int(10000000, 99999999);
        
        // 4. Prepare the INSERT statement.
        // We insert the random budget_id, the session's user_id, the item name, and the cost.
        $sql = "INSERT INTO budget_expenses (budget_id, user_id, expense_name, cost) VALUES (?, ?, ?, ?)";
        $stmt = $pdo->prepare($sql);
        
        // 5. Execute the query.
        if ($stmt->execute([$random_budget_id, $user_id, $data->name, $data->cost])) {
            echo json_encode(['status' => 'success', 'message' => 'Expense recorded.']);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Failed to save expense.']);
        }
    } catch (PDOException $e) {
        // Catch any database-level errors (like constraints or syntax issues).
        echo json_encode(['status' => 'error', 'message' => 'Database Error: ' . $e->getMessage()]);
    }

// ========================================================================
// ROUTE: UPDATE EXISTING EXPENSE (PUT REQUEST)
// ========================================================================
} elseif ($method === 'PUT') {
    
    // 1. Capture the raw JSON payload.
    $input = file_get_contents("php://input");
    $data = json_decode($input);

    // 2. Ensure all required data pieces (including the ID of the item being updated) exist.
    if (!isset($data->id) || !isset($data->name) || !isset($data->cost)) {
        echo json_encode(['status' => 'error', 'message' => 'Missing data for update.']);
        exit;
    }

    // 3. Prepare the UPDATE statement.
    // SECURITY CRITICAL: "AND user_id = ?" prevents a malicious user from guessing another 
    // person's budget_id and changing their expense data. They can only update rows they own.
    $sql = "UPDATE budget_expenses SET expense_name = ?, cost = ? WHERE budget_id = ? AND user_id = ?";
    $stmt = $pdo->prepare($sql);

    // 4. Execute the update using the data provided.
    if ($stmt->execute([$data->name, $data->cost, $data->id, $user_id])) {
        echo json_encode(['status' => 'success', 'message' => 'Expense updated.']);
    } else {
        echo json_encode(['status' => 'error', 'message' => 'Failed to update expense.']);
    }

// ========================================================================
// ROUTE: DELETE AN EXPENSE (DELETE REQUEST)
// ========================================================================
} elseif ($method === 'DELETE') {
    
    // 1. Capture the raw JSON payload to find out which item to delete.
    $input = file_get_contents("php://input");
    $data = json_decode($input);
    
    // 2. Validate that an ID was provided.
    if (!isset($data->id)) {
        echo json_encode(['status' => 'error', 'message' => 'No ID received.']);
        exit;
    }
    
    // 3. Prepare the DELETE statement.
    // SECURITY CRITICAL: Just like the PUT route, we include "AND user_id = ?" 
    // to ensure users can only delete their own data.
    $sql = "DELETE FROM budget_expenses WHERE budget_id = ? AND user_id = ?";
    $stmt = $pdo->prepare($sql);
    
    // 4. Execute the deletion.
    if ($stmt->execute([$data->id, $user_id])) {
        echo json_encode(['status' => 'success']);
    } else {
        echo json_encode(['status' => 'error', 'message' => 'Query execution failed']);
    }
}
?>