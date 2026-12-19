import { useEffect, useRef } from 'react'
import { focusableWithin, pickTabTarget } from './focus.js'

// useDialogFocus traps keyboard focus inside a modal while it is open, closes
// on Escape, locks page scroll, and restores focus to the trigger on close.
export function useDialogFocus(active, onClose) {
  const dialogRef = useRef(null)
  const closeRef = useRef(onClose)
  closeRef.current = onClose

  useEffect(() => {
    if (!active) return undefined
    const dialog = dialogRef.current
    const previous = document.activeElement
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'

    const initial = dialog?.querySelector?.('[data-autofocus]') || focusableWithin(dialog)[0] || dialog
    if (initial && typeof initial.focus === 'function') initial.focus()

    const onKeyDown = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault()
        event.stopPropagation()
        closeRef.current?.()
        return
      }
      if (event.key !== 'Tab') return
      const elements = focusableWithin(dialog)
      if (elements.length === 0) {
        event.preventDefault()
        dialog?.focus?.()
        return
      }
      const target = pickTabTarget(elements, document.activeElement, event.shiftKey)
      if (target) {
        event.preventDefault()
        target.focus()
      }
    }

    document.addEventListener('keydown', onKeyDown, true)
    return () => {
      document.removeEventListener('keydown', onKeyDown, true)
      document.body.style.overflow = previousOverflow
      if (previous && typeof previous.focus === 'function' && document.contains(previous)) {
        previous.focus()
      }
    }
  }, [active])

  return dialogRef
}
