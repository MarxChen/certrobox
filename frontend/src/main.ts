// Fonts are bundled (the appliance runs offline); no external CDN.
import '@fontsource/noto-sans-tc/400.css'
import '@fontsource/noto-sans-tc/600.css'
import '@fontsource/noto-sans-tc/700.css'
import '@fontsource/jetbrains-mono/400.css'
import '@fontsource/jetbrains-mono/600.css'
import './styles/tokens.css'
import './styles/components.css'
import './styles/app.css'

import { createPinia } from 'pinia'
import { createApp } from 'vue'

import App from './App.vue'
import { i18n } from './i18n'
import { router } from './router'
import { usePreferencesStore } from './stores/preferences'

const pinia = createPinia()
const app = createApp(App).use(pinia).use(router).use(i18n)
// Apply the stored theme to <html> before the first render (no light/dark flash).
usePreferencesStore(pinia)
app.mount('#app')
