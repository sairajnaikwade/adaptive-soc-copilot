import { type ReactNode } from 'react';
import { Shield } from 'lucide-react';

interface AuthLayoutProps {
  children: ReactNode;
}

export function AuthLayout({ children }: AuthLayoutProps) {
  return (
    <div className="flex min-h-screen bg-bg-primary">
      {/* Left branding panel */}
      <div className="hidden lg:flex lg:w-1/2 flex-col justify-between p-12 bg-bg-sidebar border-r border-border-default">
        <div>
          {/* Logo */}
          <div className="flex items-center gap-2.5 mb-12">
            <div className="flex items-center justify-center h-8 w-8 rounded-md bg-accent-primary shadow-sm">
              <Shield className="h-4 w-4 text-[#131413]" />
            </div>
            <span className="text-sm font-semibold text-text-primary tracking-tight">
              SOC CoPilot
            </span>
          </div>

          {/* Hero text */}
          <div className="max-w-md">
            <h1 className="text-2xl font-semibold text-text-primary leading-tight mb-3">
              Adaptive Security Operations Center
            </h1>
            <p className="text-xs text-text-secondary leading-relaxed">
              Monitor, detect, and respond to security threats in real time with
              AI-powered insights. Protect your organization&apos;s digital
              assets with a unified operations platform.
            </p>
          </div>
        </div>

        {/* Bottom illustration area */}
        <div className="flex items-end">
          {/* Shield illustration */}
          <div className="w-full max-w-xs">
            <svg
              viewBox="0 0 240 200"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              className="w-full text-accent-primary opacity-20"
              aria-hidden="true"
            >
              <path
                d="M120 20L40 60V120C40 164.183 74.1827 200 120 200C165.817 200 200 164.183 200 120V60L120 20Z"
                stroke="currentColor"
                strokeWidth="2"
              />
              <path
                d="M120 40L60 72V120C60 153.137 86.8629 180 120 180C153.137 180 180 153.137 180 120V72L120 40Z"
                stroke="currentColor"
                strokeWidth="1.5"
                opacity="0.6"
              />
              <path
                d="M120 60L80 84V120C80 142.091 97.9086 160 120 160C142.091 160 160 142.091 160 120V84L120 60Z"
                stroke="currentColor"
                strokeWidth="1"
                opacity="0.3"
              />
              <path
                d="M108 120L118 130L136 108"
                stroke="currentColor"
                strokeWidth="3"
                strokeLinecap="round"
                strokeLinejoin="round"
                opacity="0.8"
              />
            </svg>
          </div>
        </div>
      </div>

      {/* Right form panel */}
      <div className="flex-1 flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-sm">{children}</div>
      </div>
    </div>
  );
}
