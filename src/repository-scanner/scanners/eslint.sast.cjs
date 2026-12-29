module.exports = {
  env: { es2022: true, node: true, browser: true },
  parserOptions: { ecmaVersion: 2022, sourceType: 'module', ecmaFeatures: { jsx: true } },
  ignorePatterns: ['node_modules/', 'dist/', 'build/', 'coverage/', 'vendor/'],
  rules: {
    'no-unused-vars': 'warn',
    'no-undef': 'off',
    'no-eval': 'error',
    'no-implied-eval': 'error',
    'no-new-func': 'error',
    eqeqeq: 'warn',
    'no-empty': 'warn',
  },
};
