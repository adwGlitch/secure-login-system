const User = require('../models/User');

/**
 * Ensures the user is logged in.
 * If not, redirects to the login page with an error.
 */
const isAuthenticated = (req, res, next) => {
  if (req.session && req.session.userId) {
    return next();
  }
  req.session.error = 'You must be logged in to access this page.';
  res.redirect('/auth/login');
};

/**
 * Redirects logged-in users away from auth pages (login/register) to the dashboard.
 */
const isNotAuthenticated = (req, res, next) => {
  if (req.session && req.session.userId) {
    return res.redirect('/dashboard');
  }
  next();
};

/**
 * Middleware to ensure the user has completed OTP verification if 2FA is enabled.
 * Redirects to the OTP verification page if they haven't verified it yet.
 */
const requiresOtp = async (req, res, next) => {
  if (!req.session.userId) {
    return res.redirect('/auth/login');
  }

  try {
    const user = await User.findById(req.session.userId);
    if (!user) {
      req.session.destroy();
      return res.redirect('/auth/login');
    }

    // If 2FA is enabled on account but session OTP isn't verified
    if (user.isTwoFactorEnabled && !req.session.otpVerified) {
      req.session.error = 'Please complete 2FA OTP verification.';
      return res.redirect('/auth/verify-otp');
    }

    next();
  } catch (error) {
    console.error('Error in requiresOtp middleware:', error);
    res.status(500).render('error', {
      title: 'Internal Server Error',
      message: 'An error occurred while validating your session.'
    });
  }
};

/**
 * Middleware to check if user actually needs to be on the OTP verification page.
 * Users shouldn't be here if:
 * 1. They are not logged in.
 * 2. They don't have 2FA enabled.
 * 3. They have already verified their OTP.
 */
const needsOtpVerification = async (req, res, next) => {
  if (!req.session.userId) {
    return res.redirect('/auth/login');
  }

  try {
    const user = await User.findById(req.session.userId);
    if (!user) {
      req.session.destroy();
      return res.redirect('/auth/login');
    }

    if (!user.isTwoFactorEnabled) {
      return res.redirect('/dashboard');
    }

    if (req.session.otpVerified) {
      return res.redirect('/dashboard');
    }

    next();
  } catch (error) {
    console.error('Error in needsOtpVerification middleware:', error);
    res.redirect('/auth/login');
  }
};

/**
 * Formats flash messages and makes them available globally in all EJS templates.
 */
const flashMessages = (req, res, next) => {
  res.locals.success = req.session.success || null;
  res.locals.error = req.session.error || null;
  delete req.session.success;
  delete req.session.error;
  next();
};

/**
 * Handles CSRF errors gracefully to prevent standard raw Express stack traces from showing to users.
 */
const csrfErrorHandler = (err, req, res, next) => {
  if (err.code !== 'EBADCSRFTOKEN') {
    return next(err);
  }
  
  res.status(403);
  res.render('login', {
    title: 'Login - Secure Auth',
    error: 'Your session has expired or the form submission was untrusted. Please try again.',
    csrfToken: req.csrfToken ? req.csrfToken() : ''
  });
};

module.exports = {
  isAuthenticated,
  isNotAuthenticated,
  requiresOtp,
  needsOtpVerification,
  flashMessages,
  csrfErrorHandler
};
