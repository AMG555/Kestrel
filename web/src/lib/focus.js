// Shared focus helpers for modal dialogs. Pure functions so they can be tested
// with Node's built-in test runner without a DOM.
export const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',')

export function isFocusable(element) {
  if (!element) return false
  if (element.disabled) return false
  if (element.hidden) return false
  if (element.getAttribute && element.getAttribute('aria-hidden') === 'true') return false
  if (element.getAttribute && element.getAttribute('tabindex') === '-1') return false
  return true
}

export function focusableWithin(container) {
  if (!container || typeof container.querySelectorAll !== 'function') return []
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(isFocusable)
}

// pickTabTarget returns the element Tab (or Shift+Tab) should move to inside a
// trapped dialog. A null result means the caller should keep focus on the
// dialog itself because there are no focusable controls.
export function pickTabTarget(elements, activeElement, shiftKey) {
  if (!Array.isArray(elements) || elements.length === 0) return null
  const index = elements.indexOf(activeElement)
  if (index === -1) return shiftKey ? elements[elements.length - 1] : elements[0]
  if (shiftKey) return elements[(index - 1 + elements.length) % elements.length]
  return elements[(index + 1) % elements.length]
}
