const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

// Middleware to parse JSON
app.use(express.json());

// Configuration
const PORT = process.env.PORT || 3000;
const SECRET_KEY = 'your-secret-key-change-in-production';

// Hardcoded users with different roles
const users = [
  { id: 1, username: 'admin', password: 'admin123', role: 'admin' },
  { id: 2, username: 'moderator', password: 'mod123', role: 'moderator' },
  { id: 3, username: 'user', password: 'user123', role: 'user' }
];

// Middleware to authenticate JWT and extract user info
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ 
      error: 'Access Denied', 
      message: 'No token provided. Please login first.' 
    });
  }

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      return res.status(403).json({ 
        error: 'Forbidden', 
        message: 'Invalid or expired token.' 
      });
    }
    req.user = user;
    next();
  });
};

// RBAC Middleware - Check if user has required role(s)
const authorizeRoles = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user || !req.user.role) {
      return res.status(401).json({ 
        error: 'Unauthorized', 
        message: 'User role not found.' 
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ 
        error: 'Forbidden', 
        message: `Access denied. This route requires one of the following roles: ${allowedRoles.join(', ')}. Your role: ${req.user.role}` 
      });
    }

    next();
  };
};

// Login Route - Issues JWT with role payload
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ 
      error: 'Bad Request', 
      message: 'Username and password are required.' 
    });
  }

  // Find user
  const user = users.find(u => u.username === username && u.password === password);

  if (!user) {
    return res.status(401).json({ 
      error: 'Authentication Failed', 
      message: 'Invalid username or password.' 
    });
  }

  // Create JWT token with user info and role
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    SECRET_KEY,
    { expiresIn: '1h' }
  );

  console.log(`✓ User logged in: ${user.username} (Role: ${user.role})`);

  res.json({
    message: 'Login successful',
    token,
    user: {
      id: user.id,
      username: user.username,
      role: user.role
    }
  });
});

// Admin-only route
app.get('/admin', authenticateToken, authorizeRoles('admin'), (req, res) => {
  console.log(`✓ Admin dashboard accessed by: ${req.user.username}`);
  res.json({
    message: 'Welcome to Admin Dashboard',
    user: req.user,
    data: {
      totalUsers: users.length,
      systemStatus: 'All systems operational',
      adminPrivileges: ['Manage Users', 'System Settings', 'View All Data']
    }
  });
});

// Moderator-only route
app.get('/moderator', authenticateToken, authorizeRoles('moderator'), (req, res) => {
  console.log(`✓ Moderator panel accessed by: ${req.user.username}`);
  res.json({
    message: 'Welcome to Moderator Panel',
    user: req.user,
    data: {
      pendingReports: 5,
      moderatorTools: ['Content Moderation', 'User Reports', 'Ban Users'],
      recentActivity: 'Last 24 hours: 12 actions taken'
    }
  });
});

// User profile route - Accessible by user, moderator, and admin
app.get('/profile', authenticateToken, authorizeRoles('user', 'moderator', 'admin'), (req, res) => {
  console.log(`✓ Profile accessed by: ${req.user.username} (Role: ${req.user.role})`);
  res.json({
    message: 'User Profile',
    user: req.user,
    data: {
      accountCreated: '2024-01-01',
      lastLogin: new Date().toISOString(),
      settings: {
        notifications: true,
        privacy: 'public'
      }
    }
  });
});

// Public route (no authentication required)
app.get('/', (req, res) => {
  res.json({
    message: 'Welcome to RBAC API',
    endpoints: {
      login: 'POST /login - Login with username and password',
      admin: 'GET /admin - Admin only (requires admin role)',
      moderator: 'GET /moderator - Moderator only (requires moderator role)',
      profile: 'GET /profile - User profile (requires user, moderator, or admin role)'
    },
    testCredentials: {
      admin: { username: 'admin', password: 'admin123', role: 'admin' },
      moderator: { username: 'moderator', password: 'mod123', role: 'moderator' },
      user: { username: 'user', password: 'user123', role: 'user' }
    }
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ 
    error: 'Not Found', 
    message: 'The requested endpoint does not exist.' 
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error('Error:', err);
  res.status(500).json({ 
    error: 'Internal Server Error', 
    message: 'Something went wrong on the server.' 
  });
});

// Start server
app.listen(PORT, () => {
  console.log('\n' + '='.repeat(50));
  console.log('🚀 RBAC Express Server Started');
  console.log('='.repeat(50));
  console.log(`📡 Server running on http://localhost:${PORT}`);
  console.log(`🔐 JWT Authentication enabled`);
  console.log('\n📝 Available Test Accounts:');
  console.log('   1. Admin     → username: admin,     password: admin123');
  console.log('   2. Moderator → username: moderator, password: mod123');
  console.log('   3. User      → username: user,      password: user123');
  console.log('\n🛣️  Protected Routes:');
  console.log('   • POST /login      - Get JWT token');
  console.log('   • GET  /admin      - Admin only');
  console.log('   • GET  /moderator  - Moderator only');
  console.log('   • GET  /profile    - User, Moderator, Admin');
  console.log('\n💡 Usage:');
  console.log('   1. Login: POST /login with {"username": "admin", "password": "admin123"}');
  console.log('   2. Copy the token from response');
  console.log('   3. Access protected routes with header: Authorization: Bearer <token>');
  console.log('='.repeat(50) + '\n');
});

module.exports = app;
