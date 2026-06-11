require('dotenv').config();
const express = require('express');
const path = require('path');
const mongoose = require('mongoose');
const helmet = require('helmet');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const csrf = require('csurf');

const User = require('./models/User');
const authRoutes = require('./routes/auth');
const {
  isAuthenticated,
  requiresOtp,
  flashMessages,
  csrfErrorHandler
} = require('./middleware/authMiddleware');

const app = express();
const PORT = process.env.PORT || 3000;

// ==========================================
// DATABASE CONNECTION
// ==========================================
const dbUri = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/secure_auth';

mongoose.connect(dbUri)
  .then(() => console.log('🛡️  Connected successfully to MongoDB'))
  .catch(err => {
    console.error('🚨 MongoDB connection error on startup:', err.message);
    console.log('💡 Note: The application will run, but authentication actions will be blocked until MongoDB is online.');
  });

// Handle connection states after startup
mongoose.connection.on('disconnected', () => {
  console.log('⚠️  MongoDB disconnected. Retrying connection in background...');
});
mongoose.connection.on('reconnected', () => {
  console.log('🛡️  MongoDB connection re-established.');
});

// ==========================================
// SECURITY HEADERS & HELMET CONFIGURATION
// ==========================================
// Custom CSP configuration to allow Google Fonts, Bootstrap CSS/JS, and FontAwesome
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "https://cdn.jsdelivr.net"
        ],
        styleSrc: [
          "'self'",
          "'unsafe-inline'",
          "https://cdn.jsdelivr.net",
          "https://cdnjs.cloudflare.com",
          "https://fonts.googleapis.com"
        ],
        fontSrc: [
          "'self'",
          "https://cdnjs.cloudflare.com",
          "https://fonts.gstatic.com"
        ],
        imgSrc: ["'self'", "data:"],
        objectSrc: ["'none'"]
      }
    }
  })
);

// ==========================================
// TEMPLATE ENGINE & STATIC ASSETS
// ==========================================
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// BODY PARSING MIDDLEWARE
// ==========================================
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// ==========================================
// SESSION MANAGEMENT WITH MONGO DB STORE
// ==========================================
const sessionStore = MongoStore.create({
  mongoUrl: dbUri,
  ttl: 15 * 60, // Session duration: 15 minutes
  autoRemove: 'native',
  crypto: {
    secret: process.env.SESSION_SECRET || 'a_fallback_session_crypto_secret'
  }
});

app.use(session({
  name: 'secure_session_id', // Obscure default session cookie name
  secret: process.env.SESSION_SECRET || 'a_fallback_session_secret_for_dev_only',
  resave: false,
  saveUninitialized: false,
  store: sessionStore,
  cookie: {
    httpOnly: true, // Mitigate XSS attacks targeting cookies
    secure: process.env.NODE_ENV === 'production', // Send cookie only over HTTPS in production
    maxAge: 15 * 60 * 1000, // Cookie expiration matches session (15 mins)
    sameSite: 'lax' // Cross-Site request protection reinforcement
  }
}));

// ==========================================
// CSRF & FLASH MIDDLEWARE
// ==========================================
// CSRF token generation & validation (must be initialized after body-parsers and session)
app.use(csrf());

// Make CSRF token and database status available to EJS views
app.use((req, res, next) => {
  res.locals.csrfToken = req.csrfToken();
  
  // Track database status dynamically
  const isDbConnected = mongoose.connection.readyState === 1;
  res.locals.dbConnected = isDbConnected;
  
  // Custom offline validator: If database is disconnected, block POST requests to authentication.
  if (!isDbConnected && req.method === 'POST' && (req.path.startsWith('/auth/register') || req.path.startsWith('/auth/login'))) {
    return res.status(503).render('error', {
      title: 'Database Gateway Offline',
      message: 'The secure database is currently offline or undergoing maintenance. New registration or logins are temporarily suspended. Please start your local MongoDB service.'
    });
  }
  next();
});

// Flash messages processor
app.use(flashMessages);

// ==========================================
// APPLICATION ROUTES
// ==========================================

// Global index redirect
app.get('/', (req, res) => {
  if (req.session && req.session.userId) {
    return res.redirect('/dashboard');
  }
  res.redirect('/auth/login');
});

// Mount authentication sub-routes
app.use('/auth', authRoutes);

// Protected Dashboard Page
app.get('/dashboard', isAuthenticated, requiresOtp, async (req, res) => {
  try {
    const user = await User.findById(req.session.userId);
    if (!user) {
      req.session.destroy();
      return res.redirect('/auth/login');
    }

    res.render('dashboard', {
      title: 'Dashboard - Secure Auth',
      user,
      sessionIp: req.ip || req.headers['x-forwarded-for'] || '127.0.0.1',
      isDashboard: true
    });
  } catch (error) {
    console.error('Error fetching dashboard user data:', error.message);
    res.status(500).render('error', {
      title: 'System Error',
      message: 'Unable to retrieve your authenticated profile details.'
    });
  }
});

// ==========================================
// ERROR HANDLING MIDDLEWARES
// ==========================================

// 1. Handle CSRF failures
app.use(csrfErrorHandler);

// 2. 404 Route Not Found
app.use((req, res) => {
  res.status(404).render('error', {
    title: 'Page Not Found',
    message: 'The secure gateway could not find the requested route.'
  });
});

// 3. Generic 500 Uncaught Exception Handler
app.use((err, req, res, next) => {
  console.error('Critical Server Exception:', err.stack);
  res.status(500).render('error', {
    title: 'Internal Server Error',
    message: 'A critical server exception occurred. Please try again later.'
  });
});

// ==========================================
// SERVER INITIALIZATION
// ==========================================
app.listen(PORT, () => {
  console.log(`===================================================`);
  console.log(`🛡️  Secure Login System started successfully.`);
  console.log(`🌐 PORT: http://localhost:${PORT}`);
  console.log(`🔧 ENV : ${process.env.NODE_ENV || 'development'}`);
  console.log(`===================================================`);
});
