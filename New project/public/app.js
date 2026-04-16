const tabButtons = document.querySelectorAll("[data-tab-target]");
const tabPanes = document.querySelectorAll(".tab-pane");

function activateTab(targetId) {
  tabButtons.forEach((button) => {
    button.classList.toggle("active", button.dataset.tabTarget === targetId);
  });

  tabPanes.forEach((pane) => {
    pane.classList.toggle("active", pane.id === targetId);
  });
}

tabButtons.forEach((button) => {
  button.addEventListener("click", () => {
    activateTab(button.dataset.tabTarget);
  });
});

function getFieldValue(field) {
  return (field.value || "").trim();
}

function getAllowedEmailDomains(field) {
  return (field.dataset.allowedDomains || "")
    .split(",")
    .map((domain) => domain.trim().toLowerCase())
    .filter(Boolean);
}

function getAllowedEmailMessage(field) {
  const allowedDomains = getAllowedEmailDomains(field);
  return `Correo electronico invalido o no permitido. Usa: ${allowedDomains.join(", ")}.`;
}

function validateAllowedEmail(field) {
  const value = getFieldValue(field).toLowerCase();
  field.setCustomValidity("");

  if (!value) {
    return {
      isValid: false,
      isInvalid: false,
      message: getAllowedEmailMessage(field)
    };
  }

  if (field.validity.typeMismatch) {
    return {
      isValid: false,
      isInvalid: true,
      message: "Ingresa un correo electronico valido."
    };
  }

  const domain = value.includes("@") ? value.split("@").pop() : "";
  const allowedDomains = getAllowedEmailDomains(field);

  if (!allowedDomains.includes(domain)) {
    field.setCustomValidity("Dominio de correo no permitido.");
    return {
      isValid: false,
      isInvalid: true,
      message: getAllowedEmailMessage(field)
    };
  }

  return {
    isValid: true,
    isInvalid: false,
    message: "Correo electronico valido y permitido."
  };
}

function validateCaseCode(field) {
  const value = getFieldValue(field).toUpperCase();
  field.value = value;
  field.setCustomValidity("");

  if (!value) {
    return {
      isValid: false,
      isInvalid: false
    };
  }

  const caseCodePattern = /^[A-Z]{2,5}-\d{4}-\d{3}$/;
  if (!caseCodePattern.test(value)) {
    field.setCustomValidity("Codigo de caso invalido.");
    return {
      isValid: false,
      isInvalid: true
    };
  }

  return {
    isValid: true,
    isInvalid: false
  };
}

function normalizeHashField(field) {
  const normalizedValue = getFieldValue(field).replace(/\s+/g, "").toLowerCase();
  field.value = normalizedValue;
  return normalizedValue;
}

function validateHashField(field) {
  const value = normalizeHashField(field);
  field.setCustomValidity("");

  if (!value) {
    return {
      isValid: false,
      isInvalid: false,
      lengthValid: false,
      hexValid: false
    };
  }

  const lengthValid = value.length === 64;
  const hexValid = /^[a-f0-9]+$/.test(value);

  if (!lengthValid || !hexValid) {
    field.setCustomValidity("Hash SHA-256 invalido.");
  }

  return {
    isValid: lengthValid && hexValid,
    isInvalid: !lengthValid || !hexValid,
    lengthValid,
    hexValid
  };
}

function fieldHasValue(field) {
  if (field.tagName === "SELECT") {
    return field.value !== "";
  }
  return getFieldValue(field).length > 0;
}

function clearDynamicErrors(form) {
  form.querySelectorAll("[data-dynamic-error='true']").forEach((error) => error.remove());
}

function showFieldError(field, message) {
  const fieldName = field.name || field.id || "field";
  const selector = `[data-dynamic-error='true'][data-field-name="${fieldName}"]`;

  if (field.parentElement.querySelector(selector)) {
    return;
  }

  field.insertAdjacentHTML(
    "afterend",
    `<small class="field-error" data-dynamic-error="true" data-field-name="${fieldName}">${message}</small>`
  );
}

function setFieldState(field, isValid, hasValue, showErrors) {
  const shouldMarkInvalid = showErrors ? !isValid : hasValue && !isValid;

  field.classList.toggle("invalid", shouldMarkInvalid);
  field.classList.toggle("valid-field", hasValue && isValid);
}

function setHintState(feedback, isValid, isInvalid, validText, defaultText) {
  if (!feedback) {
    return;
  }

  feedback.textContent = isValid ? validText : defaultText;
  feedback.classList.toggle("is-valid", isValid);
  feedback.classList.toggle("is-invalid", isInvalid);
  feedback.classList.toggle("is-neutral", !isValid && !isInvalid);
}

function syncNameFeedback(form) {
  form.querySelectorAll("[data-name-feedback-id]").forEach((field) => {
    const feedback = form.querySelector(`[data-name-feedback="${field.dataset.nameFeedbackId}"]`);
    const value = getFieldValue(field);
    const minLength = Number(field.minLength || 1);
    const isValid = value.length >= minLength;
    const isInvalid = value.length > 0 && !isValid;

    setHintState(
      feedback,
      isValid,
      isInvalid,
      "Nombre valido.",
      `Debe tener al menos ${minLength} caracteres.`
    );
  });
}

function syncEmailFeedback(form) {
  form.querySelectorAll("[data-feedback-id]").forEach((field) => {
    const feedback = form.querySelector(`[data-email-feedback="${field.dataset.feedbackId}"]`);
    const emailState = validateAllowedEmail(field);

    setHintState(
      feedback,
      emailState.isValid,
      emailState.isInvalid,
      "Correo electronico valido y permitido.",
      emailState.message
    );
  });
}

function syncPasswordHint(passwordField, minLengthValid, hasValue) {
  const feedback = passwordField
    .closest("label")
    ?.querySelector(`[data-password-feedback="${passwordField.dataset.passwordId}"]`);
  const serverError = passwordField.dataset.serverError || "";

  if (!hasValue && serverError) {
    setHintState(feedback, false, true, "Contrasena valida.", serverError);
    return;
  }

  setHintState(
    feedback,
    hasValue && minLengthValid,
    hasValue && !minLengthValid,
    "Contrasena valida.",
    "Contrasena invalida. Debe tener al menos 8 caracteres."
  );
}

function syncCaseFeedback(form) {
  form.querySelectorAll("[data-case-feedback-id]").forEach((field) => {
    const feedback = form.querySelector(`[data-case-feedback="${field.dataset.caseFeedbackId}"]`);
    const caseState = validateCaseCode(field);

    setHintState(
      feedback,
      caseState.isValid,
      caseState.isInvalid,
      "Codigo de caso valido.",
      "Usa el formato SOC-2026-001."
    );
  });
}

function setChecklistItemState(item, state) {
  item.classList.toggle("is-valid", state === "valid");
  item.classList.toggle("is-invalid", state === "invalid");
  item.classList.toggle("is-pending", state === "pending");
}

function syncPasswordFeedback(form, showErrors) {
  let passwordsAreValid = true;

  form.querySelectorAll("[data-password-id]").forEach((passwordField) => {
    const passwordId = passwordField.dataset.passwordId;
    const checklist = form.querySelector(`[data-password-checklist="${passwordId}"]`);
    const confirmField = form.querySelector(`[data-password-confirm="${passwordId}"]`);
    const passwordValue = passwordField.value || "";
    const passwordHasValue = passwordValue.length > 0;
    const minLengthValid = passwordValue.length >= 8;
    const passwordNativeValid = passwordField.checkValidity();

    setFieldState(passwordField, passwordNativeValid, passwordHasValue, showErrors);
    syncPasswordHint(passwordField, minLengthValid, passwordHasValue);

    if (!minLengthValid) {
      passwordsAreValid = false;
    }

    if (checklist) {
      const minLengthItem = checklist.querySelector('[data-rule="min-length"]');
      if (minLengthItem) {
        const state = !passwordHasValue ? "pending" : minLengthValid ? "valid" : "invalid";
        setChecklistItemState(minLengthItem, state);
      }
    }

    if (!confirmField) {
      return;
    }

    const confirmValue = confirmField.value || "";
    const confirmHasValue = confirmValue.length > 0;
    const passwordsMatch = confirmHasValue && confirmValue === passwordValue;
    const confirmNativeValid = confirmField.checkValidity();
    const confirmValid = confirmNativeValid && passwordsMatch;
    const confirmFeedback = form.querySelector(`[data-confirm-feedback="${passwordId}"]`);

    setFieldState(confirmField, confirmValid, confirmHasValue, showErrors);
    setHintState(
      confirmFeedback,
      confirmValid,
      confirmHasValue && !confirmValid,
      "Las contrasenas coinciden.",
      "Las contrasenas deben coincidir."
    );

    if (!passwordsMatch) {
      passwordsAreValid = false;
    }

    const matchItem = checklist?.querySelector('[data-rule="matches"]');
    if (matchItem) {
      const state = !confirmHasValue ? "pending" : passwordsMatch ? "valid" : "invalid";
      setChecklistItemState(matchItem, state);
    }

    if (showErrors && confirmHasValue && confirmNativeValid && !passwordsMatch) {
      showFieldError(confirmField, "Las contrasenas deben coincidir.");
    }
  });

  return passwordsAreValid;
}

function syncHashFeedback(form) {
  form.querySelectorAll("[data-hash-feedback-id]").forEach((field) => {
    const hashId = field.dataset.hashFeedbackId;
    const checklist = form.querySelector(`[data-hash-checklist="${hashId}"]`);
    const hashState = validateHashField(field);
    const hasValue = getFieldValue(field).length > 0;

    const lengthItem = checklist?.querySelector('[data-rule="hash-length"]');
    if (lengthItem) {
      const state = !hasValue ? "pending" : hashState.lengthValid ? "valid" : "invalid";
      setChecklistItemState(lengthItem, state);
    }

    const hexItem = checklist?.querySelector('[data-rule="hash-hex"]');
    if (hexItem) {
      const state = !hasValue ? "pending" : hashState.hexValid ? "valid" : "invalid";
      setChecklistItemState(hexItem, state);
    }
  });
}

function syncFormState(form, showErrors = false) {
  clearDynamicErrors(form);
  form.querySelectorAll("[data-feedback-id]").forEach((field) => validateAllowedEmail(field));
  form.querySelectorAll("[data-case-feedback-id]").forEach((field) => validateCaseCode(field));
  form.querySelectorAll("[data-hash-feedback-id]").forEach((field) => validateHashField(field));

  let nativeFieldsAreValid = true;
  const fields = Array.from(form.querySelectorAll("input, select, textarea"));

  fields.forEach((field) => {
    const hasValue = fieldHasValue(field);
    const isValid = field.checkValidity();

    if (!isValid) {
      nativeFieldsAreValid = false;
    }

    setFieldState(field, isValid, hasValue, showErrors);

    if (showErrors && !isValid) {
      showFieldError(field, field.validationMessage);
    }
  });

  syncNameFeedback(form);
  syncEmailFeedback(form);
  syncCaseFeedback(form);
  syncHashFeedback(form);
  const passwordsAreValid = syncPasswordFeedback(form, showErrors);

  const submitButton = form.querySelector('button[type="submit"]');
  if (submitButton) {
    submitButton.disabled = !(nativeFieldsAreValid && passwordsAreValid);
  }

  return nativeFieldsAreValid && passwordsAreValid;
}

document.querySelectorAll(".validated-form").forEach((form) => {
  syncFormState(form);

  form.addEventListener("input", (event) => {
    if (event.target?.dataset?.serverError) {
      event.target.dataset.serverError = "";
    }
    syncFormState(form);
  });

  form.addEventListener("change", () => {
    syncFormState(form);
  });

  form.addEventListener("submit", (event) => {
    if (!syncFormState(form, true)) {
      event.preventDefault();
    }
  });
});
