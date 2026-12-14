const validator = {
  required(value, label) {
    if (value === undefined || value === null || String(value).trim() === '') {
      return `${label} is required.`;
    }
    return null;
  },
  email(value) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(value))) {
      return 'Enter a valid email address.';
    }
    return null;
  },
  password(value) {
    const v = String(value || '');
    if (v.length < 8) return 'Password must be at least 8 characters.';
    if (!/[A-Z]/.test(v)) return 'Password must include an uppercase letter.';
    if (!/[a-z]/.test(v)) return 'Password must include a lowercase letter.';
    if (!/[0-9]/.test(v)) return 'Password must include a number.';
    if (!/[^A-Za-z0-9]/.test(v)) return 'Password must include a special character.';
    return null;
  },
  name(value) {
    const v = String(value || '').trim();
    if (v.length < 2 || v.length > 80) return 'Name must be between 2 and 80 characters.';
    if (!/^[\p{L}\p{M} .'-]+$/u.test(v)) return 'Name contains invalid characters.';
    return null;
  },
  role(value) {
    return ['admin', 'manager', 'user'].includes(value) ? null : 'Select a valid role.';
  },
  status(value) {
    return ['active', 'suspended'].includes(value) ? null : 'Select a valid status.';
  },
  key(value) {
    return /^[a-z0-9_-]{2,40}$/.test(String(value || ''))
      ? null
      : 'Key must be 2-40 lowercase letters, numbers, hyphens or underscores.';
  },
  label(value) {
    const v = String(value || '').trim();
    return v.length >= 2 && v.length <= 80 ? null : 'Label must be between 2 and 80 characters.';
  },
};

function validate(schema, payload) {
  const errors = [];
  for (const [field, checks] of Object.entries(schema)) {
    for (const check of checks) {
      const error = check(payload[field], field);
      if (error) {
        errors.push({ field, message: error });
        break;
      }
    }
  }
  return errors;
}

const required = (label) => (value) => validator.required(value, label);

module.exports = { validator, validate, required };
