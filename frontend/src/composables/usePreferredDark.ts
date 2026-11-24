import { onBeforeUnmount, ref, type Ref } from 'vue'

export function usePreferredDark(): Ref<boolean> {
  const query = window.matchMedia('(prefers-color-scheme: dark)')
  const isDark = ref(query.matches)
  const onChange = (event: MediaQueryListEvent): void => {
    isDark.value = event.matches
  }
  query.addEventListener('change', onChange)
  onBeforeUnmount(() => query.removeEventListener('change', onChange))
  return isDark
}
