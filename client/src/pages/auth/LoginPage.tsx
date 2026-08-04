import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Eye, EyeOff, Shield } from 'lucide-react';
import { AuthLayout } from '@/components/layout/AuthLayout';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';

export function LoginPage() {
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);

  return (
    <AuthLayout>
      {/* Mobile logo — visible only on small screens where the left panel is hidden */}
      <div className="flex items-center gap-2.5 mb-6 lg:hidden">
        <div className="flex items-center justify-center h-8 w-8 rounded-md bg-accent-primary shadow-sm">
          <Shield className="h-4 w-4 text-[#131413]" />
        </div>
        <span className="text-sm font-semibold text-text-primary tracking-tight">
          SOC CoPilot
        </span>
      </div>

      <div>
        <h2 className="text-lg font-semibold text-text-primary mb-1">
          Welcome back
        </h2>
        <p className="text-xs text-text-secondary mb-6">
          Sign in to your account to continue
        </p>

        <form
          onSubmit={(e) => e.preventDefault()}
          className="space-y-4"
          noValidate
        >
          <Input
            label="Email"
            type="email"
            placeholder="you@example.com"
            autoComplete="email"
          />

          <div>
            <div className="flex items-center justify-between mb-1">
              <label
                htmlFor="password"
                className="text-xs font-medium text-text-primary"
              >
                Password
              </label>
              <Link
                to="/forgot-password"
                className="text-[11px] text-text-muted hover:text-accent-primary transition-colors"
              >
                Forgot password?
              </Link>
            </div>
            <Input
              id="password"
              type={showPassword ? 'text' : 'password'}
              placeholder="••••••••"
              autoComplete="current-password"
              iconRight={
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="text-text-muted hover:text-text-primary transition-colors cursor-pointer"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
              }
            />
          </div>

          {/* Remember Me */}
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-border-default bg-bg-primary text-accent-primary focus:ring-accent-primary focus:ring-offset-0 cursor-pointer accent-[#34b67c]"
            />
            <span className="text-xs text-text-secondary">Remember me</span>
          </label>

          <Button type="submit" fullWidth size="md">
            Sign in
          </Button>
        </form>

        <p className="mt-6 text-center text-xs text-text-muted">
          Don&apos;t have an account?{' '}
          <Link
            to="/register"
            className="text-accent-primary hover:underline font-medium"
          >
            Register Organization
          </Link>
        </p>
      </div>
    </AuthLayout>
  );
}
