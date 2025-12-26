<?php
// داتا بيز
$host = "localhost";
$username = "root";
$password = "";
$database_name = "testdatabase";

// متغيرات لحفظ الرسايل
$results = [];
$message = "";
$searchTerm = "";
$isInjectionAttempt = false;

// اتصال للداتا بيز
try {
    $connection = new mysqli($host, $username, $password, $database_name);
    
    // Check connection
    if ($connection->connect_error) {
        die("Connection failed: " . $connection->connect_error);
    }
    
    // Set charset
    $connection->set_charset("utf8mb4");
    
} catch (Exception $e) {
    die("Connection error: " . $e->getMessage());
}

// دالة للكشف عن الحقن
function detectInjectionAttempt($input) {
    $patterns = [
        '/(\bOR\b.*=.*)/i',
        '/(\bAND\b.*=.*)/i',
        '/(\bUNION\b.*\bSELECT\b)/i',
        '/(\bDROP\b.*\bTABLE\b)/i',
        '/(\bINSERT\b.*\bINTO\b)/i',
        '/(\bDELETE\b.*\bFROM\b)/i',
        '/(\bUPDATE\b.*\bSET\b)/i',
        "/(--|;|\/\*|\*\/)/",
        "/('.*OR.*'.*=.*')/i",
        "/(\bEXEC\b|\bEXECUTE\b)/i"
    ];
    
    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $input)) {
            return true;
        }
    }
    return false;
}

// الفورم
if (isset($_POST['search'])) {
    $searchTerm = $_POST['username'] ?? '';
    
    if (!empty($searchTerm)) {
        // كشف الحقن
        $isInjectionAttempt = detectInjectionAttempt($searchTerm);
        
        //منع الحفن
        $stmt = $connection->prepare("SELECT * FROM users WHERE username = ?");
        
        if ($stmt) {
            $stmt->bind_param("s", $searchTerm);
            $stmt->execute();
            $result = $stmt->get_result();
            
            if ($result->num_rows > 0) {
                while ($row = $result->fetch_assoc()) {
                    $results[] = $row;
                }
                $message = "Found " . count($results) . " result(s)";
            } else {
                if ($isInjectionAttempt) {
                    $message = "SQL Injection attempt detected and blocked!";
                } else {
                    $message = "No results found";
                }
            }
            
            $stmt->close();
        } else {
            $message = "Error preparing query";
        }
    } else {
        $message = "Please enter a username to search";
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SQL Injection</title>
    <link rel="stylesheet" href="ass_3.css">
</head>
<body>
    <div class="container">
        <div style="text-align: center;">
            <h1>Injection Search Form</h1>
            <span class="security-badge">✓ SQL Injection Protected</span>
        </div>

        <form method="POST" action="">
            <div class="form-group">
                <label for="username">Search Username:</label>
                <input 
                    type="text" 
                    id="username" 
                    name="username" 
                    placeholder="Enter username to search..."
                    value="<?php echo htmlspecialchars($searchTerm); ?>"
                    required
                >
            </div>
            
            <button type="submit" name="search">Search</button>
        </form>
        
        <?php if (!empty($message)): ?>
            <?php if ($isInjectionAttempt): ?>
                <div class="message warning">
                    <?php echo htmlspecialchars($message); ?>
                </div>
                
                <div class="injection-alert">
                    <h3>SQL Injection Attempt Detected!</h3>
                    
                    <div class="details">
                        <p><strong>Your Input:</strong></p>
                        <code><?php echo htmlspecialchars($searchTerm); ?></code>
                    </div>
                </div>
            <?php else: ?>
                <div class="message <?php echo !empty($results) ? 'success' : 'error'; ?>">
                    <?php echo htmlspecialchars($message); ?>
                </div>
            <?php endif; ?>
        <?php endif; ?>
        
        <?php if (!empty($results)): ?>
            <div class="results">
                <h2 style="color: #667eea; margin-bottom: 15px;">Search Results:</h2>
                <?php foreach ($results as $row): ?>
                    <div class="result-item">
                        <p><strong>ID:</strong> <?php echo htmlspecialchars($row['id'] ?? 'N/A'); ?></p>
                        <p><strong>Username:</strong> <?php echo htmlspecialchars($row['username'] ?? 'N/A'); ?></p>
                        <?php if (isset($row['email'])): ?>
                            <p><strong>Email:</strong> <?php echo htmlspecialchars($row['email']); ?></p>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
        
        <div class="example-box">
            <h3>Test Examples:</h3>
            <p><strong>Normal Search:</strong> Try <code>admin</code> or <code>user</code></p>
            <p><strong>SQL Injection Attempts (Protected):</strong></p>
            <p>• <code>' OR '1'='1</code></p>
            <p>• <code>admin' OR 1=1--</code></p>
            <p>All malicious inputs will be treated as plain text and won't execute </p>
        </div>
    </div>
</body>
</html>

<?php
// Close connection
$connection->close();
?>