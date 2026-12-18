import { reactive, ref } from 'vue';

// Pure validation helper (usable in unit tests without Vue)
export function validateValues(values, rules = {}) {
  const errors = {};
  let valid = true;

  for (const [field, fieldRules] of Object.entries(rules)) {
    const val = values?.[field];
    const list = Array.isArray(fieldRules) ? fieldRules : [fieldRules];
    for (const rule of list) {
      if (!rule) continue;
      if (rule.required && (val === undefined || val === null || String(val).trim() === '')) {
        errors[field] = rule.message || `${field} is required`;
        valid = false;
        break;
      }
      if (val !== undefined && val !== null && String(val) !== '') {
        const str = String(val);
        if (rule.minLength && str.length < rule.minLength) {
          errors[field] = rule.message || `${field} must be at least ${rule.minLength} characters`;
          valid = false;
          break;
        }
        if (rule.maxLength && str.length > rule.maxLength) {
          errors[field] = rule.message || `${field} must be at most ${rule.maxLength} characters`;
          valid = false;
          break;
        }
        if (rule.pattern && !rule.pattern.test(str)) {
          errors[field] = rule.message || `${field} format is invalid`;
          valid = false;
          break;
        }
      }
      if (typeof rule.validate === 'function') {
        const msg = rule.validate(val, values);
        if (msg) {
          errors[field] = msg;
          valid = false;
          break;
        }
      }
    }
  }

  return { valid, errors };
}

export function useForm(initialValues = {}, rules = {}) {
  const values = reactive({ ...initialValues });
  const errors = reactive({});
  const touched = reactive({});
  const submitting = ref(false);

  const clearErrors = () => {
    for (const k of Object.keys(errors)) {
      delete errors[k];
    }
  };

  const validateField = (field) => {
    touched[field] = true;
    const single = rules[field] ? { [field]: rules[field] } : {};
    const res = validateValues(values, single);
    if (res.errors[field]) {
      errors[field] = res.errors[field];
      return false;
    }
    delete errors[field];
    return true;
  };

  const validate = () => {
    const res = validateValues(values, rules);
    clearErrors();
    Object.assign(errors, res.errors);
    for (const k of Object.keys(rules)) {
      touched[k] = true;
    }
    return res.valid;
  };

  const reset = (nextValues = initialValues) => {
    for (const k of Object.keys(values)) {
      delete values[k];
    }
    Object.assign(values, nextValues);
    clearErrors();
    for (const k of Object.keys(touched)) {
      delete touched[k];
    }
  };

  return {
    values,
    errors,
    touched,
    submitting,
    validate,
    validateField,
    clearErrors,
    reset,
  };
}
