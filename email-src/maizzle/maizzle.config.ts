import { defineConfig } from '@maizzle/framework'

export default defineConfig({
  content: ['email-src/maizzle/emails/**/*.vue'],
  output: {
    path: 'templates/email/identity',
    extension: 'html.twig',
  },
  static: {
    source: [],
  },
})