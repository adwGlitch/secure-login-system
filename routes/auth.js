const express = require('express');
const { body, validationResult } = require('express-validator');
const rateLimit = require('express-rate-limit');
const nodemailer = require('nodemailer');
const User = require('../models/User');
const {
  isNotAuthenticated,
  isAuthenticated,
  needsOtpVerification
} = require('../middleware/authMiddleware');

const router = express.Router();

// Rate limiter for login and OTP attempts (10 attempts per 15 minutes)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  handler: (req, res) => {
    req.session.error = 'Too many authentication attempts. Please try again after 15 minutes.';
    const redirectUrl = req.path.includes('otp') ? '/auth/verify-otp' : '/auth/login';
    res.redirect(redirectUrl);
  }
});

// Helper: Generate a secure 6-digit numerical OTP
const generateOTP = () => {
  return Math.floor(100000 + Math.random() * 900000).toString();
};

// Helper: Send OTP via Mailer or Fallback to Console
const sendOtpEmail = async (email, otpCode) => {
  const mailSubject = 'Your Secure Auth OTP Verification Code';
  const textContent = `Your verification code is: ${otpCode}. It is valid for ${process.env.OTP_EXPIRY_MINUTES || 5} minutes.`;
  const htmlContent = `
    <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #e0e0e0; border-radius: 10px;">
      <h2 style="color: #4f46e5; text-align: center;">Secure Login Verification</h2>
      <p>Hello,</p>
      <p>A login request was initiated for your account. Please use the following One-Time Password (OTP) to complete your authentication:</p>
      <div style="background-color: #f3f4f6; padding: 15px; text-align: center; border-radius: 5px; font-size: 24px; font-weight: bold; letter-spacing: 5px; color: #111827; margin: 20px 0;">
        ${otpCode}
      </div>
      <p style="color: #ef4444; font-size: 14px;">This code will expire in ${process.env.OTP_EXPIRY_MINUTES || 5} minutes. If you did not request this login, please change your password immediately.</p>
      <hr style="border: 0; border-top: 1px solid #e5e7eb; margin: 20px 0;" />
      <p style="font-size: 12px; color: #6b7280; text-align: center;">Secure Login System &bull; Educational Demo</p>
    </div>
  `;

  // Try configured SMTP first
  if (process.env.SMTP_USER && process.env.SMTP_PASS) {
    try {
      const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: parseInt(process.env.SMTP_PORT) || 587,
        secure: parseInt(process.env.SMTP_PORT) === 465,
        auth: {
          user: process.env.SMTP_USER,
          pass: process.env.SMTP_PASS
        }
      });

      await transporter.sendMail({
        from: process.env.SMTP_FROM,
        to: email,
        subject: mailSubject,
        text: textContent,
        html: htmlContent
      });
      console.log(`[SMTP] Verification email sent to: ${email}`);
      return true;
    } catch (error) {
      console.error('[SMTP Error] Failed to send email via custom SMTP. Falling back to dev account.', error);
    }
  }

  // Fallback 1: Attempt to create Ethereal Email test account in development
  if (process.env.NODE_ENV !== 'production') {
    try {
      const testAccount = await nodemailer.createTestAccount();
      const transporter = nodemailer.createTransport({
        host: 'smtp.ethereal.email',
        port: 587,
        secure: false,
        auth: {
          user: testAccount.user,
          pass: testAccount.pass
        }
      });

      const info = await transporter.sendMail({
        from: '"Secure Auth Support" <no-reply@authsystem.local>',
        to: email,
        subject: mailSubject,
        text: textContent,
        html: htmlContent
      });

      console.log('\n================================================================');
      console.log('📬 [ETHEREAL EMAIL] Mock mail sent successfully!');
      console.log(`Preview URL: ${nodemailer.getTestMessageUrl(info)}`);
      console.log('================================================================\n');
    } catch (err) {
      console.error('[Ethereal Mail Error] Failed to generate Ethereal mail:', err.message);
    }
  }

  // Fallback 2: Always print to console in a prominent style
  console.log('\n⚡==============================================================');
  console.log(`🔑 SECURITY OTP GENERATED FOR USER: ${email}`);
  console.log(`   OTP CODE: ${otpCode}`);
  console.log(`   EXPIRY  : ${process.env.OTP_EXPIRY_MINUTES || 5} minutes`);
  console.log('==============================================================⚡\n');
  return true;
};

// ==========================================
// REGISTER ROUTES
// ==========================================

router.get('/register', isNotAuthenticated, (req, res) => {
  res.render('register', { title: 'Register - Secure Auth', errors: [], data: {} });
});

router.post('/register', isNotAuthenticated, [
  // Full Name validation
  body('name')
    .trim()
    .notEmpty().withMessage('Full name is required')
    .isLength({ max: 50 }).withMessage('Name cannot exceed 50 characters')
    .matches(/^[a-zA-Z\s.-]+$/).withMessage('Name can only contain letters, spaces, hyphens, and dots'),

  // Email validation & sanitization
  body('email')
    .trim()
    .notEmpty().withMessage('Email address is required')
    .isEmail().withMessage('Please enter a valid email address')
    .normalizeEmail(),

  // Password validation (min 8 chars, 1 uppercase, 1 lowercase, 1 number, 1 special char)
  body('password')
    .isLength({ min: 8 }).withMessage('Password must be at least 8 characters long')
    .matches(/[A-Z]/).withMessage('Password must contain at least one uppercase letter')
    .matches(/[a-z]/).withMessage('Password must contain at least one lowercase letter')
    .matches(/[0-9]/).withMessage('Password must contain at least one number')
    .matches(/[!@#$%^&*(),.?":{}|<>]/).withMessage('Password must contain at least one special character'),

  // Confirm password verification
  body('confirmPassword')
    .custom((value, { req }) => {
      if (value !== req.body.password) {
        throw new Error('Passwords do not match');
      }
      return true;
    })
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).render('register', {
      title: 'Register - Secure Auth',
      errors: errors.array(),
      data: req.body
    });
  }

  const { name, email, password } = req.body;
  const ip = req.ip || req.headers['x-forwarded-for'];
  const userAgent = req.headers['user-agent'];

  try {
    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).render('register', {
        title: 'Register - Secure Auth',
        errors: [{ msg: 'An account with that email address already exists.' }],
        data: req.body
      });
    }

    // Create user object
    const newUser = new User({ name, email, password });
    
    // Log registration security event
    newUser.securityLogs.push({
      action: 'Account Registered',
      ip,
      userAgent
    });

    await newUser.save();
    
    req.session.success = 'Registration successful! You can now log in.';
    res.redirect('/auth/login');
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).render('register', {
      title: 'Register - Secure Auth',
      errors: [{ msg: 'An error occurred during registration. Please try again.' }],
      data: req.body
    });
  }
});

// ==========================================
// LOGIN ROUTES
// ==========================================

router.get('/login', isNotAuthenticated, (req, res) => {
  res.render('login', { title: 'Login - Secure Auth', errors: [] });
});

router.post('/login', isNotAuthenticated, authLimiter, [
  body('email').trim().isEmail().withMessage('Enter a valid email address').normalizeEmail(),
  body('password').notEmpty().withMessage('Password is required')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).render('login', {
      title: 'Login - Secure Auth',
      errors: errors.array()
    });
  }

  const { email, password } = req.body;
  const ip = req.ip || req.headers['x-forwarded-for'];
  const userAgent = req.headers['user-agent'];

  try {
    const user = await User.findOne({ email });
    if (!user) {
      // Avoid revealing that user doesn't exist to prevent enumeration attacks
      return res.status(401).render('login', {
        title: 'Login - Secure Auth',
        errors: [{ msg: 'Invalid email or password.' }]
      });
    }

    // Check account lockout status
    if (user.isLocked()) {
      const minutesLeft = Math.ceil((user.lockUntil - Date.now()) / (60 * 1000));
      return res.status(403).render('login', {
        title: 'Login - Secure Auth',
        errors: [{ msg: `This account is locked due to too many failed login attempts. Try again in ${minutesLeft} minute(s).` }]
      });
    }

    // Verify password
    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      await user.incrementLoginAttempts(ip, userAgent);
      return res.status(401).render('login', {
        title: 'Login - Secure Auth',
        errors: [{ msg: 'Invalid email or password.' }]
      });
    }

    // Reset login attempts after successful authentication
    await user.resetLoginAttempts();

    // Check if Two-Factor Authentication is enabled
    if (user.isTwoFactorEnabled) {
      const otp = generateOTP();
      const expiryMinutes = parseInt(process.env.OTP_EXPIRY_MINUTES) || 5;

      user.otpCode = otp;
      user.otpExpires = Date.now() + expiryMinutes * 60 * 1000;
      
      // Log 2FA prompt event
      await user.addSecurityLog('2FA OTP Requested', ip, userAgent);

      // Send OTP to user's email
      await sendOtpEmail(user.email, otp);

      // Create a temporary session for verification
      req.session.tempUserId = user._id;
      
      // Redirect to OTP entry page
      return res.redirect('/auth/verify-otp');
    }

    // No 2FA: Log user in directly
    req.session.userId = user._id;
    
    // Log successful login
    await user.addSecurityLog('Login Successful (Password Only)', ip, userAgent);

    req.session.success = `Welcome back, ${user.name}!`;
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).render('login', {
      title: 'Login - Secure Auth',
      errors: [{ msg: 'An internal server error occurred.' }]
    });
  }
});

// ==========================================
// TWO-FACTOR AUTHENTICATION ROUTES
// ==========================================

router.get('/verify-otp', needsOtpVerification, (req, res) => {
  res.render('otp', { title: 'Verify OTP - Secure Auth', errors: [] });
});

router.post('/verify-otp', needsOtpVerification, authLimiter, [
  body('otp').trim().isNumeric().isLength({ min: 6, max: 6 }).withMessage('OTP must be a 6-digit number')
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).render('otp', {
      title: 'Verify OTP - Secure Auth',
      errors: errors.array()
    });
  }

  const { otp } = req.body;
  const ip = req.ip || req.headers['x-forwarded-for'];
  const userAgent = req.headers['user-agent'];

  try {
    const user = await User.findById(req.session.tempUserId);
    if (!user) {
      req.session.destroy();
      return res.redirect('/auth/login');
    }

    // Validate code and check expiration
    if (!user.otpCode || user.otpCode !== otp) {
      await user.addSecurityLog('Failed OTP Verification (Incorrect Code)', ip, userAgent);
      return res.status(400).render('otp', {
        title: 'Verify OTP - Secure Auth',
        errors: [{ msg: 'Invalid verification code.' }]
      });
    }

    if (user.otpExpires < Date.now()) {
      await user.addSecurityLog('Failed OTP Verification (Code Expired)', ip, userAgent);
      return res.status(400).render('otp', {
        title: 'Verify OTP - Secure Auth',
        errors: [{ msg: 'Verification code has expired. Please request a new one.' }]
      });
    }

    // Success: Promote session to authenticated
    req.session.userId = user._id;
    req.session.otpVerified = true;
    delete req.session.tempUserId;

    // Clear OTP fields in the database
    user.otpCode = null;
    user.otpExpires = null;
    
    await user.addSecurityLog('Login Successful (2FA Verified)', ip, userAgent);

    req.session.success = `2FA Verification successful. Welcome, ${user.name}!`;
    res.redirect('/dashboard');
  } catch (error) {
    console.error('OTP Verification error:', error);
    res.status(500).render('otp', {
      title: 'Verify OTP - Secure Auth',
      errors: [{ msg: 'An internal server error occurred.' }]
    });
  }
});

router.post('/resend-otp', needsOtpVerification, async (req, res) => {
  const ip = req.ip || req.headers['x-forwarded-for'];
  const userAgent = req.headers['user-agent'];

  try {
    const user = await User.findById(req.session.tempUserId);
    if (!user) {
      return res.status(400).json({ success: false, message: 'Invalid session' });
    }

    const otp = generateOTP();
    const expiryMinutes = parseInt(process.env.OTP_EXPIRY_MINUTES) || 5;

    user.otpCode = otp;
    user.otpExpires = Date.now() + expiryMinutes * 60 * 1000;
    
    await user.addSecurityLog('2FA OTP Resent', ip, userAgent);
    await sendOtpEmail(user.email, otp);

    req.session.success = 'A new verification code has been sent to your email.';
    res.redirect('/auth/verify-otp');
  } catch (error) {
    console.error('OTP Resend error:', error);
    req.session.error = 'Failed to resend validation code. Please try again.';
    res.redirect('/auth/verify-otp');
  }
});

// ==========================================
// PROFILE 2FA TOGGLE
// ==========================================

router.post('/toggle-2fa', isAuthenticated, async (req, res) => {
  const ip = req.ip || req.headers['x-forwarded-for'];
  const userAgent = req.headers['user-agent'];

  try {
    const user = await User.findById(req.session.userId);
    if (!user) {
      return res.redirect('/auth/login');
    }

    user.isTwoFactorEnabled = !user.isTwoFactorEnabled;
    const actionText = user.isTwoFactorEnabled ? 'Enabled 2FA' : 'Disabled 2FA';
    
    await user.addSecurityLog(actionText, ip, userAgent);
    
    req.session.success = `Two-factor authentication has been successfully ${user.isTwoFactorEnabled ? 'enabled' : 'disabled'}.`;
    res.redirect('/dashboard');
  } catch (error) {
    console.error('Toggle 2FA error:', error);
    req.session.error = 'Failed to update 2FA configuration.';
    res.redirect('/dashboard');
  }
});

// ==========================================
// LOGOUT ROUTE
// ==========================================

router.get('/logout', async (req, res) => {
  const ip = req.ip || req.headers['x-forwarded-for'];
  const userAgent = req.headers['user-agent'];
  const userId = req.session.userId;

  if (userId) {
    try {
      const user = await User.findById(userId);
      if (user) {
        await user.addSecurityLog('User Logged Out', ip, userAgent);
      }
    } catch (err) {
      console.error('Error recording logout event:', err);
    }
  }

  req.session.destroy((err) => {
    if (err) {
      console.error('Session destruction error:', err);
    }
    res.redirect('/auth/login');
  });
});

module.exports = router;
