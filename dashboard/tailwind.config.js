/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        bg: '#0B0F14',
        surface: '#121821',
        border: '#1E2733',
        text: '#E6EDF3',
        muted: '#7D8A9A',
        accent: {
          green: '#3FB950',
          amber: '#D29922',
          orange: '#F0883E',
          red: '#F85149',
          cyan: '#39C5CF',
          blue: '#388BFD',
        },
      },
      fontFamily: {
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
        sans: ['"Inter"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'fade-in': 'fadeIn 0.2s ease-in-out',
        'slide-in-right': 'slideInRight 0.25s ease-out',
        'glow-red': 'glowRed 2s ease-in-out infinite',
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: 0, transform: 'translateY(4px)' },
          '100%': { opacity: 1, transform: 'translateY(0)' },
        },
        slideInRight: {
          '0%': { opacity: 0, transform: 'translateX(20px)' },
          '100%': { opacity: 1, transform: 'translateX(0)' },
        },
        glowRed: {
          '0%, 100%': { boxShadow: '0 0 8px rgba(248,81,73,0.3)' },
          '50%': { boxShadow: '0 0 20px rgba(248,81,73,0.7)' },
        },
      },
    },
  },
  plugins: [],
}
