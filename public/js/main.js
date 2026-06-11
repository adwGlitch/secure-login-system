document.addEventListener('DOMContentLoaded', () => {
  // ==========================================
  // THEME MANAGEMENT (Dark / Light Theme Toggle)
  // ==========================================
  const themeToggleBtn = document.getElementById('themeToggleBtn');
  const themeIcon = themeToggleBtn ? themeToggleBtn.querySelector('i') : null;
  const themeText = themeToggleBtn ? themeToggleBtn.querySelector('span') : null;

  // Retrieve theme preference from localStorage or default to dark
  const currentTheme = localStorage.getItem('theme') || 'dark';
  document.documentElement.setAttribute('data-theme', currentTheme);
  updateThemeUI(currentTheme);

  if (themeToggleBtn) {
    themeToggleBtn.addEventListener('click', () => {
      const activeTheme = document.documentElement.getAttribute('data-theme');
      const newTheme = activeTheme === 'dark' ? 'light' : 'dark';
      
      document.documentElement.setAttribute('data-theme', newTheme);
      localStorage.setItem('theme', newTheme);
      updateThemeUI(newTheme);
    });
  }

  function updateThemeUI(theme) {
    if (!themeIcon || !themeText) return;
    if (theme === 'light') {
      themeIcon.className = 'fas fa-moon';
      themeText.textContent = 'Dark Mode';
    } else {
      themeIcon.className = 'fas fa-sun';
      themeText.textContent = 'Light Mode';
    }
  }

  // ==========================================
  // PASSWORD VISIBILITY TOGGLER
  // ==========================================
  const togglePasswordIcons = document.querySelectorAll('.password-toggle-icon');
  togglePasswordIcons.forEach(icon => {
    icon.addEventListener('click', () => {
      const targetId = icon.getAttribute('data-target');
      const passwordInput = document.getElementById(targetId);
      
      if (passwordInput) {
        if (passwordInput.type === 'password') {
          passwordInput.type = 'text';
          icon.className = 'fas fa-eye-slash password-toggle-icon';
        } else {
          passwordInput.type = 'password';
          icon.className = 'fas fa-eye password-toggle-icon';
        }
      }
    });
  });

  // ==========================================
  // PASSWORD STRENGTH METER (Registration Page)
  // ==========================================
  const passwordInput = document.getElementById('passwordRegister');
  const strengthBarFill = document.getElementById('strengthBarFill');
  const strengthFeedback = document.getElementById('strengthFeedback');

  if (passwordInput && strengthBarFill) {
    passwordInput.addEventListener('input', () => {
      const val = passwordInput.value;
      const criteria = {
        length: val.length >= 8,
        uppercase: /[A-Z]/.test(val),
        lowercase: /[a-z]/.test(val),
        number: /[0-9]/.test(val),
        special: /[!@#$%^&*(),.?":{}|<>]/.test(val)
      };

      // Update Checklist UI
      let metCount = 0;
      for (const [key, met] of Object.entries(criteria)) {
        const item = document.getElementById(`req-${key}`);
        if (item) {
          if (met) {
            item.classList.add('valid');
            const icon = item.querySelector('i');
            if (icon) icon.className = 'fas fa-check-circle me-1';
            metCount++;
          } else {
            item.classList.remove('valid');
            const icon = item.querySelector('i');
            if (icon) icon.className = 'far fa-circle me-1';
          }
        }
      }

      // Calculate entropy (rough estimate)
      let poolSize = 0;
      if (criteria.lowercase) poolSize += 26;
      if (criteria.uppercase) poolSize += 26;
      if (criteria.number) poolSize += 10;
      if (criteria.special) poolSize += 32;

      let entropy = 0;
      if (val.length > 0 && poolSize > 0) {
        entropy = Math.round(val.length * Math.log2(poolSize));
      }

      // Determine Strength Levels
      let percentage = (metCount / 5) * 100;
      let color = 'var(--danger)';
      let label = 'Very Weak';

      if (val.length > 0) {
        if (metCount === 5) {
          color = 'var(--success)';
          label = `Strong (Entropy: ${entropy} bits)`;
        } else if (metCount >= 3) {
          color = 'var(--warning)';
          label = `Medium (Entropy: ${entropy} bits)`;
        } else {
          color = 'var(--danger)';
          label = `Weak (Entropy: ${entropy} bits)`;
        }
      } else {
        percentage = 0;
        label = 'Enter a password';
      }

      // Update strength bar UI
      strengthBarFill.style.width = `${percentage}%`;
      strengthBarFill.style.backgroundColor = color;
      if (strengthFeedback) {
        strengthFeedback.textContent = label;
        strengthFeedback.style.color = color;
      }
    });
  }

  // ==========================================
  // SPLIT OTP PIN INPUTS (OTP Verification Page)
  // ==========================================
  const otpBoxes = document.querySelectorAll('.otp-box');
  const otpForm = document.getElementById('otpForm');
  const hiddenOtpInput = document.getElementById('hiddenOtp');

  if (otpBoxes.length > 0 && otpForm && hiddenOtpInput) {
    // Focus first element on page load
    otpBoxes[0].focus();

    otpBoxes.forEach((box, idx) => {
      // Auto advance to next box on numerical entry
      box.addEventListener('input', (e) => {
        const value = e.target.value;
        // Strip non-numbers
        e.target.value = value.replace(/[^0-9]/g, '');

        if (e.target.value.length === 1) {
          if (idx < otpBoxes.length - 1) {
            otpBoxes[idx + 1].focus();
          }
        }
      });

      // Shift back to previous box on backspace
      box.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace') {
          if (box.value.length === 0 && idx > 0) {
            otpBoxes[idx - 1].focus();
            otpBoxes[idx - 1].value = '';
          } else {
            box.value = '';
          }
          e.preventDefault();
        }
      });

      // Support paste command across inputs
      box.addEventListener('paste', (e) => {
        e.preventDefault();
        const clipboardData = e.clipboardData || window.clipboardData;
        const pastedText = clipboardData.getData('Text').trim();

        if (/^\d{6}$/.test(pastedText)) {
          otpBoxes.forEach((b, i) => {
            b.value = pastedText[i];
          });
          otpBoxes[otpBoxes.length - 1].focus();
        }
      });
    });

    // Populate hidden input with 6-digit combined code before form submit
    otpForm.addEventListener('submit', (e) => {
      let combinedOtp = '';
      otpBoxes.forEach(box => {
        combinedOtp += box.value;
      });

      if (combinedOtp.length !== 6) {
        e.preventDefault();
        alert('Please enter a complete 6-digit verification code.');
        return;
      }

      hiddenOtpInput.value = combinedOtp;
    });
  }

  // ==========================================
  // OTP RESEND TIMER & ACTION
  // ==========================================
  const countdownTimer = document.getElementById('countdownTimer');
  const resendBtn = document.getElementById('resendOtpBtn');

  if (countdownTimer && resendBtn) {
    let timeLeft = 60; // 60 seconds cooldown for resending
    
    // Disable button first
    resendBtn.disabled = true;
    resendBtn.classList.add('text-muted');

    const intervalId = setInterval(() => {
      timeLeft--;
      if (timeLeft <= 0) {
        clearInterval(intervalId);
        countdownTimer.textContent = 'You can now request a new code.';
        resendBtn.disabled = false;
        resendBtn.classList.remove('text-muted');
      } else {
        countdownTimer.textContent = `Resend available in ${timeLeft}s`;
      }
    }, 1000);
  }
});
