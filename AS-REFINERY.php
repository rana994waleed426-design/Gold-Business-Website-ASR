<?php
// Error reporting enable
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);
error_reporting(E_ALL);
?>
<?php
// AS-REFINERY.php
// Single-file AS-REFINERY with fixes: logout, CSRF, edit form, image upload, validation

session_start();

// Database setup (SQLite for simplicity)
$db_file = __DIR__ . '/AS-REFINERY.db';

try {
    $pdo = new PDO("sqlite:$db_file");
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec("PRAGMA foreign_keys = ON");

    // Create tables if they don't exist
    $pdo->exec("CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        serial_number TEXT UNIQUE NOT NULL,
        product_name TEXT NOT NULL,
        weight REAL NOT NULL,
        purity TEXT NOT NULL,
        price REAL NOT NULL,
        image_url TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )");

    $pdo->exec("CREATE TABLE IF NOT EXISTS admin_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )");

    // Create default admin user if not exists
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM admin_users WHERE username = 'admin'");
    $stmt->execute();
    if ($stmt->fetchColumn() == 0) {
        $hashed_password = password_hash('admin123', PASSWORD_DEFAULT);
        $pdo->prepare("INSERT INTO admin_users (username, password) VALUES ('admin', ?)")->execute([$hashed_password]);
    }

} catch (PDOException $e) {
    // For safety: do not echo DB errors to users. Log and show friendly message.
    error_log("DB error: " . $e->getMessage());
    die("A database error occurred. Please check server logs.");
}

// ---------- Helper utilities ----------
function csrf_token() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verify_csrf($token) {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], (string)$token);
}

function safe_output($s) {
    return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
}

function handle_uploaded_image($file_field) {
    // Returns relative URL to uploaded image on success, or null on no upload.
    if (empty($_FILES[$file_field]) || $_FILES[$file_field]['error'] === UPLOAD_ERR_NO_FILE) {
        return null;
    }

    $file = $_FILES[$file_field];

    if ($file['error'] !== UPLOAD_ERR_OK) {
        return null;
    }

    // Basic checks
    $maxBytes = 2 * 1024 * 1024; // 2 MB
    if ($file['size'] > $maxBytes) {
        throw new RuntimeException("Uploaded file too large (max 10MB).");
    }

    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $mime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    $allowed = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/gif' => 'gif'];
    if (!isset($allowed[$mime])) {
        throw new RuntimeException("Unsupported image type. Allowed: JPG, PNG, GIF.");
    }

    $ext = $allowed[$mime];

    $uploadsDir = __DIR__ . '/uploads';
    if (!is_dir($uploadsDir)) {
        if (!mkdir($uploadsDir, 0755, true)) {
            throw new RuntimeException("Unable to create uploads directory.");
        }
    }

    // safe filename
    $base = bin2hex(random_bytes(8));
    $filename = $base . "." . $ext;
    $destination = $uploadsDir . '/' . $filename;

    if (!move_uploaded_file($file['tmp_name'], $destination)) {
        throw new RuntimeException("Failed to move uploaded file.");
    }

    // Return web-accessible relative path
    return 'uploads/' . $filename;
}

// ---------- Logout handling ----------
if (isset($_GET['logout'])) {
    // Destroy session safely
    $_SESSION = [];
    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000,
            $params["path"], $params["domain"],
            $params["secure"], $params["httponly"]
        );
    }
    session_destroy();
    header("Location: AS-REFINERY.php?page=admin");
    exit;
}

// Messages containers
$login_error = $add_error = $add_success = $update_error = $update_success = $delete_error = $delete_success = null;

// ---------- Handle POST requests ----------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // LOGIN
    if (isset($_POST['login'])) {
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        try {
            $stmt = $pdo->prepare("SELECT * FROM admin_users WHERE username = ?");
            $stmt->execute([$username]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);

            if ($user && password_verify($password, $user['password'])) {
                $_SESSION['admin_logged_in'] = true;
                $_SESSION['admin_username'] = $username;
                // regenerate session id after login
                session_regenerate_id(true);
                header("Location: AS-REFINERY.php?page=admin");
                exit;
            } else {
                $login_error = "Invalid username or password";
            }
        } catch (PDOException $e) {
            error_log("Login error: " . $e->getMessage());
            $login_error = "An error occurred while logging in.";
        }
    }

    // The following actions require admin login
    if (!empty($_POST) && isset($_POST['action']) && !isset($login_error)) {
        // Verify admin session
        if (empty($_SESSION['admin_logged_in'])) {
            die("Unauthorized action.");
        }

        // Verify CSRF token
        $token = $_POST['csrf_token'] ?? '';
        if (!verify_csrf($token)) {
            die("Invalid CSRF token.");
        }

        // ADD PRODUCT
        if ($_POST['action'] === 'add_product') {
            $serial_number = trim($_POST['serial_number'] ?? '');
            $product_name = trim($_POST['product_name'] ?? '');
            $weight = $_POST['weight'] ?? '';
            $purity = trim($_POST['purity'] ?? '');
            $price = $_POST['price'] ?? '';
            $image_url = trim($_POST['image_url'] ?? '');

            // Validation
            if ($serial_number === '' || $product_name === '') {
                $add_error = "Serial number and product name are required.";
            } elseif (!is_numeric($weight) || $weight <= 0) {
                $add_error = "Weight must be a positive number.";
            } elseif (!is_numeric($price) || $price < 0) {
                $add_error = "Price must be a non-negative number.";
            } else {
                try {
                    // Handle uploaded file (optional)
                    $uploaded = null;
                    try {
                        $uploaded = handle_uploaded_image('image_file');
                    } catch (RuntimeException $re) {
                        // treat upload error as non-fatal: set add_error and continue (or you can choose to abort)
                        $add_error = $re->getMessage();
                    }

                    $final_image = $uploaded ?: ($image_url ?: 'https://placehold.co/400x300/gold/white?text=Gold+Product');

                    $stmt = $pdo->prepare("INSERT INTO products (serial_number, product_name, weight, purity, price, image_url) VALUES (?, ?, ?, ?, ?, ?)");
                    $stmt->execute([$serial_number, $product_name, (float)$weight, $purity, (float)$price, $final_image]);
                    $add_success = "Product added successfully!";
                } catch (PDOException $e) {
                    error_log("Add product error: " . $e->getMessage());
                    if (strpos($e->getMessage(), 'UNIQUE') !== false) {
                        $add_error = "Serial number already exists.";
                    } else {
                        $add_error = "An error occurred while adding the product.";
                    }
                }
            }
        }

        // UPDATE PRODUCT
        if ($_POST['action'] === 'update_product') {
            $id = (int)($_POST['product_id'] ?? 0);
            $serial_number = trim($_POST['serial_number'] ?? '');
            $product_name = trim($_POST['product_name'] ?? '');
            $weight = $_POST['weight'] ?? '';
            $purity = trim($_POST['purity'] ?? '');
            $price = $_POST['price'] ?? '';
            $image_url = trim($_POST['image_url'] ?? '');

            if ($id <= 0) {
                $update_error = "Invalid product ID.";
            } elseif ($serial_number === '' || $product_name === '') {
                $update_error = "Serial number and product name are required.";
            } elseif (!is_numeric($weight) || $weight <= 0) {
                $update_error = "Weight must be a positive number.";
            } elseif (!is_numeric($price) || $price < 0) {
                $update_error = "Price must be a non-negative number.";
            } else {
                try {
                    // Handle uploaded file (optional)
                    $uploaded = null;
                    try {
                        $uploaded = handle_uploaded_image('image_file');
                    } catch (RuntimeException $re) {
                        // set update_error but still allow update if admin chooses to rely on image_url
                        $update_error = $re->getMessage();
                    }

                    // Determine final image: uploaded takes precedence, then posted image_url, then keep existing if both empty
                    if ($uploaded) {
                        $final_image = $uploaded;
                    } elseif ($image_url) {
                        $final_image = $image_url;
                    } else {
                        // fetch existing image_url to preserve it
                        $stmt = $pdo->prepare("SELECT image_url FROM products WHERE id = ?");
                        $stmt->execute([$id]);
                        $existing = $stmt->fetchColumn();
                        $final_image = $existing ?: 'https://placehold.co/400x300/gold/white?text=Gold+Product';
                    }

                    $stmt = $pdo->prepare("UPDATE products SET serial_number = ?, product_name = ?, weight = ?, purity = ?, price = ?, image_url = ? WHERE id = ?");
                    $stmt->execute([$serial_number, $product_name, (float)$weight, $purity, (float)$price, $final_image, $id]);
                    $update_success = "Product updated successfully!";
                } catch (PDOException $e) {
                    error_log("Update product error: " . $e->getMessage());
                    if (strpos($e->getMessage(), 'UNIQUE') !== false) {
                        $update_error = "Serial number already exists for another product.";
                    } else {
                        $update_error = "An error occurred while updating the product.";
                    }
                }
            }
        }

        // DELETE PRODUCT
        if ($_POST['action'] === 'delete_product') {
            $id = (int)($_POST['product_id'] ?? 0);
            if ($id <= 0) {
                $delete_error = "Invalid product ID.";
            } else {
                try {
                    // optionally, remove uploaded file from uploads/ (safe check)
                    $stmt = $pdo->prepare("SELECT image_url FROM products WHERE id = ?");
                    $stmt->execute([$id]);
                    $img = $stmt->fetchColumn();
                    if ($img && strpos($img, 'uploads/') === 0) {
                        $path = __DIR__ . '/' . $img;
                        if (is_file($path)) {
                            @unlink($path);
                        }
                    }

                    $stmt = $pdo->prepare("DELETE FROM products WHERE id = ?");
                    $stmt->execute([$id]);
                    $delete_success = "Product deleted successfully!";
                } catch (PDOException $e) {
                    error_log("Delete product error: " . $e->getMessage());
                    $delete_error = "An error occurred while deleting the product.";
                }
            }
        }
    }
}

// ---------- Handle search shortcut (GET) ----------
if (isset($_GET['search']) && isset($_GET['serial_number'])) {
    $serial_number = trim($_GET['serial_number']);
    header("Location: AS-REFINERY.php?page=details&serial=" . urlencode($serial_number));
    exit;
}

// ---------- Page routing ----------
$page = isset($_GET['page']) ? $_GET['page'] : 'search';

// fetch details if required
$product = null;
$product_error = null;
if ($page === 'details' && isset($_GET['serial'])) {
    $serial = $_GET['serial'];
    $stmt = $pdo->prepare("SELECT * FROM products WHERE serial_number = ?");
    $stmt->execute([$serial]);
    $product = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$product) {
        $product_error = "No product found with this Serial Number.";
    }
}

// Admin-only data
$products = [];
$total_products = 0;
$total_value = 0.0;
if (!empty($_SESSION['admin_logged_in'])) {
    $search_term = isset($_GET['search_term']) ? '%' . $_GET['search_term'] . '%' : '%';
    $stmt = $pdo->prepare("SELECT * FROM products WHERE serial_number LIKE ? OR product_name LIKE ? ORDER BY created_at DESC");
    $stmt->execute([$search_term, $search_term]);
    $products = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $total_products = (int)$pdo->query("SELECT COUNT(*) FROM products")->fetchColumn();
    $total_value = (float)$pdo->query("SELECT COALESCE(SUM(price),0) FROM products")->fetchColumn();
}

// For edit form prefill
$edit_product = null;
if ($page === 'edit_product' && isset($_GET['product_id']) && !empty($_SESSION['admin_logged_in'])) {
    $pid = (int)$_GET['product_id'];
    $stmt = $pdo->prepare("SELECT * FROM products WHERE id = ?");
    $stmt->execute([$pid]);
    $edit_product = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$edit_product) {
        $edit_product = null;
    }
}

// HTML below
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AS-REFINERY</title>
    <style>
        /* (kept most of your original CSS; slightly trimmed for brevity) */
        *{margin:0;padding:0;box-sizing:border-box}
        body{font-family:'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;background:linear-gradient(135deg,#f8f9fa 0%,#e9ecef 100%);min-height:100vh}
        .container{max-width:1200px;margin:0 auto;padding:20px}
        .header{background:linear-gradient(135deg,#ffd700 0%,#daa520 100%);color:white;padding:1rem 2rem;box-shadow:0 4px 6px rgba(0,0,0,0.1)}
        .nav{display:flex;justify-content:space-between;align-items:center}
        .logo{font-size:1.8rem;font-weight:bold;color:#2c3e50}
        .nav-links{display:flex;gap:2rem;list-style:none}
        .nav-links a{color:#2c3e50;text-decoration:none;font-weight:500;padding:0.5rem 1rem;border-radius:5px}
        .hero{text-align:center;padding:4rem 2rem;background:white;border-radius:15px;margin:2rem 0;box-shadow:0 10px 25px rgba(0,0,0,0.1)}
        .search-box{max-width:500px;margin:0 auto}
        .search-input{width:100%;padding:1rem 1.5rem;font-size:1.1rem;border:2px solid #ffd700;border-radius:50px;outline:none}
        .search-btn{margin-top:1rem;padding:1rem 2rem;background:linear-gradient(135deg,#ffd700 0%,#daa520 100%);color:white;border:none;border-radius:50px;font-size:1.1rem;cursor:pointer}
        .product-card{background:white;border-radius:15px;padding:2rem;margin:2rem 0;box-shadow:0 5px 15px rgba(0,0,0,0.1);text-align:center}
        .product-image{width:100%;max-width:400px;height:300px;object-fit:cover;border-radius:10px;margin-bottom:1.5rem}
        .product-detail{margin-bottom:1rem;padding:0.5rem;background:#f8f9fa;border-radius:5px;text-align:left}
        .detail-label{font-weight:bold;color:#2c3e50}
        .error-message{background:#ffe6e6;color:#d63031;padding:1rem;border-radius:5px;margin:1rem 0;text-align:center}
        .success-message{background:#d4edda;color:#155724;padding:1rem;border-radius:5px;margin:1rem 0;text-align:center}
        .admin-container{background:white;border-radius:15px;padding:2rem;margin:2rem 0;box-shadow:0 5px 15px rgba(0,0,0,0.1)}
        .stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem;margin-bottom:2rem}
        .stat-card{background:linear-gradient(135deg,#ffd700 0%,#daa520 100%);color:white;padding:1.5rem;border-radius:10px;text-align:center}
        .stat-number{font-size:2rem;font-weight:bold;margin-bottom:0.5rem}
        .product-table{width:100%;border-collapse:collapse;margin-top:2rem}
        .product-table th,.product-table td{padding:1rem;text-align:left;border-bottom:1px solid #eee}
        .product-table th{background:#f8f9fa;font-weight:bold;color:#2c3e50}
        .btn{padding:0.5rem 1rem;border:none;border-radius:5px;cursor:pointer;font-weight:500;transition:all .3s}
        .btn-primary{background:#3498db;color:white}
        .btn-warning{background:#f39c12;color:white}
        .btn-danger{background:#e74c3c;color:white}
        .btn-success{background:#27ae60;color:white}
        .form-group{margin-bottom:1rem}
        .form-label{display:block;margin-bottom:.5rem;font-weight:bold;color:#2c3e50}
        .form-input{width:100%;padding:.75rem;border:2px solid #ddd;border-radius:5px;font-size:1rem}
        .login-container{max-width:400px;margin:4rem auto;background:white;padding:2rem;border-radius:15px;box-shadow:0 10px 25px rgba(0,0,0,0.1)}
        .login-title{text-align:center;color:#2c3e50;margin-bottom:2rem}
        @media (max-width:768px){.nav{flex-direction:column;gap:1rem}.hero h1{font-size:2rem}}
    </style>
</head>
<body>
    <div class="header">
        <div class="container">
            <nav class="nav">
                <div class="logo">AS-REFINERY</div>
                <ul class="nav-links">
                    <li><a href="AS-REFINERY.php?page=search">Home</a></li>
                    <li><a href="AS-REFINERY.php?page=admin">Admin</a></li>
                </ul>
            </nav>
        </div>
    </div>

    <div class="container">
        <?php if ($page === 'search'): ?>
            <div class="hero">
                <h1>Find Your Gold Product</h1>
                <p>Enter the serial number to view product details</p>
                <div class="search-box">
                    <form method="GET" action="AS-REFINERY.php">
                        <input type="hidden" name="page" value="search">
                        <input type="text" name="serial_number" class="search-input" placeholder="Enter Serial Number..." required>
                        <button type="submit" name="search" class="search-btn">Search Product</button>
                    </form>
                </div>
            </div>

        <?php elseif ($page === 'details'): ?>
            <?php if ($product_error): ?>
                <div class="error-message">
                    <h2>Product Not Found</h2>
                    <p><?php echo safe_output($product_error); ?></p>
                    <br><a href="AS-REFINERY.php?page=search" class="btn btn-primary">Back to Search</a>
                </div>
            <?php elseif ($product): ?>
                <div class="product-card">
                    <h2>Product Details</h2>
                    <img src="<?php echo safe_output($product['image_url']); ?>" alt="Gold product with serial number <?php echo safe_output($product['serial_number']); ?>" class="product-image">

                    <div class="product-details">
                        <div class="product-detail">
                            <span class="detail-label">Serial Number:</span> <?php echo safe_output($product['serial_number']); ?>
                        </div>
                        <div class="product-detail">
                            <span class="detail-label">Product Name:</span> <?php echo safe_output($product['product_name']); ?>
                        </div>
                        <div class="product-detail">
                            <span class="detail-label">Weight:</span> <?php echo safe_output($product['weight']); ?> grams
                        </div>
                        <div class="product-detail">
                            <span class="detail-label">Purity:</span> <?php echo safe_output($product['purity']); ?>
                        </div>
                        <div class="product-detail">
                            <span class="detail-label">Price:</span> $<?php echo number_format($product['price'], 2); ?>
                        </div>
                    </div>

                    <a href="AS-REFINERY.php?page=search" class="btn btn-primary">Search Another Product</a>
                </div>
            <?php endif; ?>

        <?php elseif ($page === 'admin'): ?>
            <?php if (!isset($_SESSION['admin_logged_in'])): ?>
                <div class="login-container">
                    <h2 class="login-title">Admin Login</h2>
                    <?php if (isset($login_error)): ?>
                        <div class="error-message"><?php echo safe_output($login_error); ?></div>
                    <?php endif; ?>
                    <form method="POST">
                        <div class="form-group">
                            <label class="form-label">Username</label>
                            <input type="text" name="username" class="form-input" required>
                        </div>
                        <div class="form-group">
                            <label class="form-label">Password</label>
                            <input type="password" name="password" class="form-input" required>
                        </div>
                        <button type="submit" name="login" class="btn btn-primary" style="width:100%;">Login</button>
                    </form>
                    <div style="margin-top:1rem;text-align:center;color:#7f8c8d;">
                        Default credentials: admin / admin123
                    </div>
                </div>
            <?php else: ?>
                <div class="admin-container">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem">
                        <h2>Admin Dashboard</h2>
                        <div>
                            <a href="AS-REFINERY.php?page=admin&logout=true" class="btn btn-danger">Logout</a>
                        </div>
                    </div>

                    <div class="stats-grid">
                        <div class="stat-card">
                            <div class="stat-number"><?php echo $total_products; ?></div>
                            <div class="stat-label">Total Products</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-number">--</div>
                            <div class="stat-label">Sold Items</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-number">$<?php echo number_format($total_value, 2); ?></div>
                            <div class="stat-label">Total Value</div>
                        </div>
                    </div>

                    <h3>Add New Product</h3>
                    <?php if ($add_success): ?>
                        <div class="success-message"><?php echo safe_output($add_success); ?></div>
                    <?php endif; ?>
                    <?php if ($add_error): ?>
                        <div class="error-message"><?php echo safe_output($add_error); ?></div>
                    <?php endif; ?>

                    <form method="POST" enctype="multipart/form-data" style="margin-bottom:2rem">
                        <input type="hidden" name="csrf_token" value="<?php echo safe_output(csrf_token()); ?>">
                        <input type="hidden" name="action" value="add_product">
                        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem">
                            <div class="form-group">
                                <label class="form-label">Serial Number</label>
                                <input type="text" name="serial_number" class="form-input" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Product Name</label>
                                <input type="text" name="product_name" class="form-input" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Weight (grams)</label>
                                <input type="number" step="0.01" name="weight" class="form-input" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Purity</label>
                                <input type="text" name="purity" class="form-input" placeholder="e.g., 22k, 24k" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Price ($)</label>
                                <input type="number" step="0.01" name="price" class="form-input" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Image URL (optional)</label>
                                <input type="url" name="image_url" class="form-input" placeholder="Leave empty for default image">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Or Upload Image (optional, JPG/PNG/GIF, max 10MB)</label>
                                <input type="file" name="image_file" accept="image/*" class="form-input">
                            </div>
                        </div>
                        <button type="submit" class="btn btn-success" style="margin-top:0.5rem">Add Product</button>
                    </form>

                    <h3>Search Products</h3>
                    <form method="GET" style="margin-bottom:2rem">
                        <input type="hidden" name="page" value="admin">
                        <div class="form-group">
                            <input type="text" name="search_term" class="form-input" placeholder="Search by serial number or product name..." value="<?php echo isset($_GET['search_term']) ? safe_output($_GET['search_term']) : ''; ?>">
                        </div>
                        <button type="submit" class="btn btn-primary">Search</button>
                        <a href="AS-REFINERY.php?page=admin" class="btn" style="margin-left:0.5rem">Clear</a>
                    </form>

                    <h3>Product List</h3>
                    <?php if ($update_success): ?>
                        <div class="success-message"><?php echo safe_output($update_success); ?></div>
                    <?php endif; ?>
                    <?php if ($update_error): ?>
                        <div class="error-message"><?php echo safe_output($update_error); ?></div>
                    <?php endif; ?>
                    <?php if ($delete_success): ?>
                        <div class="success-message"><?php echo safe_output($delete_success); ?></div>
                    <?php endif; ?>
                    <?php if ($delete_error): ?>
                        <div class="error-message"><?php echo safe_output($delete_error); ?></div>
                    <?php endif; ?>

                    <?php if (empty($products)): ?>
                        <p>No products found.</p>
                    <?php else: ?>
                        <table class="product-table">
                            <thead>
                                <tr>
                                    <th>Serial Number</th>
                                    <th>Product Name</th>
                                    <th>Weight</th>
                                    <th>Purity</th>
                                    <th>Price</th>
                                    <th>Image</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($products as $product): ?>
                                <tr>
                                    <td><?php echo safe_output($product['serial_number']); ?></td>
                                    <td><?php echo safe_output($product['product_name']); ?></td>
                                    <td><?php echo safe_output($product['weight']); ?>g</td>
                                    <td><?php echo safe_output($product['purity']); ?></td>
                                    <td>$<?php echo number_format($product['price'], 2); ?></td>
                                    <td>
                                        <img src="<?php echo safe_output($product['image_url'] ?: 'https://placehold.co/100x75/gold/white?text=Gold'); ?>" alt="Gold product <?php echo safe_output($product['serial_number']); ?>" style="width:100px;height:75px;object-fit:cover;border-radius:5px">
                                    </td>
                                    <td>
                                        <form method="GET" action="AS-REFINERY.php" style="display:inline;">
                                            <input type="hidden" name="page" value="edit_product">
                                            <input type="hidden" name="product_id" value="<?php echo (int)$product['id']; ?>">
                                            <button type="submit" class="btn btn-warning">Edit</button>
                                        </form>

                                        <form method="POST" style="display:inline;margin-left:0.5rem" onsubmit="return confirm('Are you sure you want to delete this product?');">
                                            <input type="hidden" name="csrf_token" value="<?php echo safe_output(csrf_token()); ?>">
                                            <input type="hidden" name="action" value="delete_product">
                                            <input type="hidden" name="product_id" value="<?php echo (int)$product['id']; ?>">
                                            <button type="submit" class="btn btn-danger">Delete</button>
                                        </form>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    <?php endif; ?>
                </div>
            <?php endif; ?>

        <?php elseif ($page === 'edit_product' && isset($_SESSION['admin_logged_in'])): ?>
            <?php if (!$edit_product): ?>
                <div class="error-message">
                    <h2>Product Not Found</h2>
                    <p>The product you are trying to edit does not exist.</p>
                    <a href="AS-REFINERY.php?page=admin" class="btn btn-primary">Back to Admin</a>
                </div>
            <?php else: ?>
                <div class="admin-container">
                    <h2>Edit Product</h2>
                    <?php if ($update_success): ?>
                        <div class="success-message"><?php echo safe_output($update_success); ?></div>
                    <?php endif; ?>
                    <?php if ($update_error): ?>
                        <div class="error-message"><?php echo safe_output($update_error); ?></div>
                    <?php endif; ?>

                    <form method="POST" enctype="multipart/form-data">
                        <input type="hidden" name="csrf_token" value="<?php echo safe_output(csrf_token()); ?>">
                        <input type="hidden" name="action" value="update_product">
                        <input type="hidden" name="product_id" value="<?php echo (int)$edit_product['id']; ?>">

                        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1rem">
                            <div class="form-group">
                                <label class="form-label">Serial Number</label>
                                <input type="text" name="serial_number" class="form-input" required value="<?php echo safe_output($edit_product['serial_number']); ?>">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Product Name</label>
                                <input type="text" name="product_name" class="form-input" required value="<?php echo safe_output($edit_product['product_name']); ?>">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Weight (grams)</label>
                                <input type="number" step="0.01" name="weight" class="form-input" required value="<?php echo safe_output($edit_product['weight']); ?>">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Purity</label>
                                <input type="text" name="purity" class="form-input" required value="<?php echo safe_output($edit_product['purity']); ?>">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Price ($)</label>
                                <input type="number" step="0.01" name="price" class="form-input" required value="<?php echo safe_output($edit_product['price']); ?>">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Image URL (optional)</label>
                                <input type="url" name="image_url" class="form-input" value="<?php echo safe_output($edit_product['image_url']); ?>">
                            </div>
                            <div class="form-group">
                                <label class="form-label">Or Upload New Image (optional)</label>
                                <input type="file" name="image_file" accept="image/*" class="form-input">
                            </div>
                        </div>

                        <button type="submit" class="btn btn-success" style="margin-top:0.5rem">Update Product</button>
                        <a href="AS-REFINERY.php?page=admin" class="btn" style="margin-left:0.5rem">Cancel</a>
                    </form>
                </div>
            <?php endif; ?>
        <?php endif; ?>
    </div>

    <script>
        document.addEventListener('DOMContentLoaded', function() {
            const searchInput = document.querySelector('.search-input');
            if (searchInput) searchInput.focus();

            // Submit GET forms on enter (makes mobile a bit nicer)
            document.querySelectorAll('form[method="GET"]').forEach(function(frm){
                frm.addEventListener('keypress', function(e){
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        frm.submit();
                    }
                });
            });
        });
    </script>
</body>
</html>
