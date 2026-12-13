/**
 * The page in App.vue is keyed by path, so changing only the query keeps it mounted (list
 * filters live in the query). A top-bar link that opens the list already shown with other
 * filters (global search "view all", UI v2 WP-5) bumps this counter to remount the page, which
 * then reads its filters from the new query.
 */
import { ref } from 'vue'

export const viewReloadKey = ref(0)

export function reloadView(): void {
  viewReloadKey.value += 1
}
