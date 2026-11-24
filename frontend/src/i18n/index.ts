import { createI18n } from 'vue-i18n'

import en from './locales/en'
import zhTW from './locales/zh-TW'

export type MessageSchema = typeof zhTW
export type AppLocale = 'zh-TW' | 'en'

export const i18n = createI18n<[MessageSchema], AppLocale>({
  legacy: false,
  locale: 'zh-TW',
  fallbackLocale: 'zh-TW',
  messages: { 'zh-TW': zhTW, en },
})
