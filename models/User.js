const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const Schema = mongoose.Schema;

// Helper schema for security audit logging
const securityLogSchema = new Schema({
  action: {
    type: String,
    required: true
  },
  ip: String,
  userAgent: String,
  timestamp: {
    type: Date,
    default: Date.now
  }
});

const userSchema = new Schema({
  name: {
    type: String,
    required: [true, 'Full name is required'],
    trim: true
  },
  email: {
    type: String,
    required: [true, 'Email address is required'],
    unique: true,
    lowercase: true,
    trim: true
  },
  password: {
    type: String,
    required: [true, 'Password is required']
  },
  // Two-Factor Authentication
  isTwoFactorEnabled: {
    type: Boolean,
    default: false
  },
  otpCode: {
    type: String,
    default: null
  },
  otpExpires: {
    type: Date,
    default: null
  },
  // Brute-force prevention / Account Lockout
  loginAttempts: {
    type: Number,
    required: true,
    default: 0
  },
  lockUntil: {
    type: Date,
    default: null
  },
  // Audit Trail
  securityLogs: [securityLogSchema]
}, {
  timestamps: true
});

// Hash password before saving
userSchema.pre('save', async function (next) {
  const user = this;

  // Only hash password if it has been modified or is new
  if (!user.isModified('password')) {
    return next();
  }

  try {
    const salt = await bcrypt.genSalt(12); // Using cost factor of 12 for strong security
    user.password = await bcrypt.hash(user.password, salt);
    next();
  } catch (err) {
    next(err);
  }
});

// Compare password for login
userSchema.methods.comparePassword = async function (candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

// Check if account is currently locked out
userSchema.methods.isLocked = function () {
  return !!(this.lockUntil && this.lockUntil > Date.now());
};

// Handle failed login attempt (brute-force defense)
userSchema.methods.incrementLoginAttempts = async function (ip, userAgent) {
  // If lockout expired, reset attempts first
  if (this.lockUntil && this.lockUntil < Date.now()) {
    return this.updateOne({
      $set: { loginAttempts: 1 },
      $unset: { lockUntil: 1 }
    });
  }

  const updates = { $inc: { loginAttempts: 1 } };
  
  // Lock account after 5 consecutive failed attempts
  if (this.loginAttempts + 1 >= 5) {
    // Lock for 15 minutes
    updates.$set = { lockUntil: Date.now() + 15 * 60 * 1000 };
    
    // Add security log for account lockout
    this.securityLogs.push({
      action: 'Account Locked Out (Too many failed login attempts)',
      ip,
      userAgent
    });
  } else {
    this.securityLogs.push({
      action: `Failed Login Attempt (${this.loginAttempts + 1}/5)`,
      ip,
      userAgent
    });
  }

  return this.updateOne(updates);
};

// Reset login attempts after successful login
userSchema.methods.resetLoginAttempts = function () {
  return this.updateOne({
    $set: { loginAttempts: 0 },
    $unset: { lockUntil: 1 }
  });
};

// Record custom security event
userSchema.methods.addSecurityLog = async function (action, ip, userAgent) {
  this.securityLogs.push({ action, ip, userAgent });
  
  // Cap logs to the last 50 entries to prevent document bloat
  if (this.securityLogs.length > 50) {
    this.securityLogs.shift();
  }
  
  return this.save();
};

module.exports = mongoose.model('User', userSchema);
