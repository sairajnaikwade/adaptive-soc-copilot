import { useState } from 'react';
import { Link } from 'react-router-dom';
import clsx from 'clsx';
import {
  Shield,
  Sparkles,
  Building2,
  Palette,
  CheckCircle2,
  ChevronRight,
  ChevronLeft,
  Upload,
} from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { Input } from '@/components/ui/Input';
import { Select } from '@/components/ui/Select';

const steps = [
  { id: 1, label: 'Welcome', icon: <Sparkles className="h-4 w-4" /> },
  { id: 2, label: 'Organization', icon: <Building2 className="h-4 w-4" /> },
  { id: 3, label: 'Branding', icon: <Palette className="h-4 w-4" /> },
  { id: 4, label: 'Complete', icon: <CheckCircle2 className="h-4 w-4" /> },
];

export function OnboardingPage() {
  const [currentStep, setCurrentStep] = useState(1);

  const goNext = () => setCurrentStep((prev) => Math.min(prev + 1, 4));
  const goPrev = () => setCurrentStep((prev) => Math.max(prev - 1, 1));

  return (
    <div className="min-h-screen bg-bg-primary flex flex-col">
      {/* Top bar */}
      <header className="flex items-center h-12 px-4 border-b border-border-default shrink-0">
        <div className="flex items-center gap-2.5">
          <div className="flex items-center justify-center h-7 w-7 rounded-md bg-accent-primary shadow-sm">
            <Shield className="h-3.5 w-3.5 text-[#131413]" />
          </div>
          <span className="text-xs font-semibold text-text-primary tracking-tight">
            SOC CoPilot
          </span>
        </div>
      </header>

      {/* Content */}
      <div className="flex-1 flex flex-col items-center justify-center p-4 sm:p-8">
        <div className="w-full max-w-xl">
          {/* Stepper */}
          <nav aria-label="Progress" className="mb-8">
            <ol className="flex items-center">
              {steps.map((step, index) => (
                <li
                  key={step.id}
                  className={clsx(
                    'flex items-center',
                    index < steps.length - 1 && 'flex-1'
                  )}
                >
                  <div className="flex items-center gap-2">
                    <div
                      className={clsx(
                        'flex items-center justify-center h-7 w-7 rounded-full border transition-colors text-xs',
                        currentStep > step.id
                          ? 'border-[#34b67c] bg-[#34b67c] text-[#131413]'
                          : currentStep === step.id
                            ? 'border-[#34b67c] bg-[#34b67c] text-[#131413]'
                            : 'border-border-default bg-bg-secondary text-text-muted'
                      )}
                      aria-current={
                        currentStep === step.id ? 'step' : undefined
                      }
                    >
                      {currentStep > step.id ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        step.icon
                      )}
                    </div>
                    <span
                      className={clsx(
                        'hidden sm:block text-xs font-medium',
                        currentStep >= step.id
                          ? 'text-text-primary'
                          : 'text-text-muted'
                      )}
                    >
                      {step.label}
                    </span>
                  </div>

                  {/* Connector line */}
                  {index < steps.length - 1 && (
                    <div
                      className={clsx(
                        'flex-1 h-px mx-3',
                        currentStep > step.id
                          ? 'bg-[#34b67c]'
                          : 'bg-border-default'
                      )}
                      aria-hidden="true"
                    />
                  )}
                </li>
              ))}
            </ol>

            {/* Progress bar */}
            <div className="mt-4 h-1 w-full bg-bg-secondary rounded-full overflow-hidden">
              <div
                className="h-full bg-[#34b67c] rounded-full transition-all duration-300 ease-out"
                style={{ width: `${((currentStep - 1) / (steps.length - 1)) * 100}%` }}
              />
            </div>
          </nav>

          {/* Step content */}
          <div className="animate-fade-in">
            {currentStep === 1 && <StepWelcome />}
            {currentStep === 2 && <StepOrganization />}
            {currentStep === 3 && <StepBranding />}
            {currentStep === 4 && <StepComplete />}
          </div>

          {/* Actions */}
          <div className="flex items-center justify-between mt-8">
            <Button
              variant="ghost"
              onClick={goPrev}
              disabled={currentStep === 1}
              iconLeft={<ChevronLeft className="h-3.5 w-3.5" />}
              size="sm"
            >
              Back
            </Button>

            {currentStep < 4 ? (
              <Button
                onClick={goNext}
                iconRight={<ChevronRight className="h-3.5 w-3.5" />}
                size="sm"
              >
                Continue
              </Button>
            ) : (
              <Button
                onClick={() => {}}
                iconRight={<ChevronRight className="h-3.5 w-3.5" />}
                size="sm"
              >
                <Link to="/" className="text-[#131413] no-underline font-semibold">
                  Go to Dashboard
                </Link>
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

/* ── Step Components ───────────────────────────────── */

function StepWelcome() {
  return (
    <div className="text-center">
      <div className="flex justify-center mb-4">
        <div className="flex items-center justify-center h-12 w-12 rounded-xl bg-[#34b67c]/10 border border-[#34b67c]/20">
          <Sparkles className="h-6 w-6 text-[#34b67c]" />
        </div>
      </div>
      <h2 className="text-lg font-semibold text-text-primary mb-2">
        Welcome to SOC CoPilot
      </h2>
      <p className="text-xs text-text-secondary max-w-sm mx-auto leading-relaxed">
        Let&apos;s set up your security operations center in a few quick steps.
        This will only take a minute.
      </p>
    </div>
  );
}

function StepOrganization() {
  return (
    <div>
      <h2 className="text-base font-semibold text-text-primary mb-1">
        Organization Details
      </h2>
      <p className="text-xs text-text-secondary mb-5">
        Tell us about your organization so we can personalize your experience.
      </p>
      <div className="space-y-3.5">
        <Input
          label="Organization Name"
          placeholder="Acme Corporation"
        />
        <Select
          label="Industry"
          options={[
            { label: 'Technology', value: 'tech' },
            { label: 'Finance', value: 'finance' },
            { label: 'Healthcare', value: 'healthcare' },
            { label: 'Government', value: 'gov' },
            { label: 'Education', value: 'edu' },
            { label: 'Other', value: 'other' },
          ]}
          placeholder="Select your industry"
          defaultValue=""
        />
        <Select
          label="Organization Size"
          options={[
            { label: '1–10 employees', value: 'xs' },
            { label: '11–50 employees', value: 'sm' },
            { label: '51–200 employees', value: 'md' },
            { label: '201–1000 employees', value: 'lg' },
            { label: '1000+ employees', value: 'xl' },
          ]}
          placeholder="Select size"
          defaultValue=""
        />
      </div>
    </div>
  );
}

function StepBranding() {
  return (
    <div>
      <h2 className="text-base font-semibold text-text-primary mb-1">
        Branding
      </h2>
      <p className="text-xs text-text-secondary mb-5">
        Customize the look and feel of your SOC dashboard.
      </p>
      <div className="space-y-4">
        {/* Logo upload placeholder */}
        <div>
          <label className="text-xs font-medium text-text-primary block mb-1.5">
            Organization Logo
          </label>
          <div className="flex items-center justify-center h-24 rounded-lg border border-dashed border-border-default hover:border-zinc-700 transition-colors cursor-pointer bg-bg-secondary/30">
            <div className="text-center">
              <Upload className="h-5 w-5 text-text-muted mx-auto mb-1" />
              <p className="text-xs text-text-muted">
                Click to upload or drag and drop
              </p>
              <p className="text-[10px] text-text-muted mt-0.5">
                SVG, PNG, or JPG (max 2MB)
              </p>
            </div>
          </div>
        </div>

        {/* Color picker placeholder */}
        <div>
          <label className="text-xs font-medium text-text-primary block mb-1.5">
            Brand Color
          </label>
          <div className="flex items-center gap-2.5">
            {['#34b67c', '#3B82F6', '#8B5CF6', '#EC4899', '#F59E0B', '#EF4444'].map(
              (color) => (
                <button
                  key={color}
                  className="h-6 w-6 rounded-full border-2 border-transparent hover:border-white/30 transition-colors cursor-pointer"
                  style={{ backgroundColor: color }}
                  aria-label={`Select color ${color}`}
                />
              )
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function StepComplete() {
  return (
    <div className="text-center">
      <div className="flex justify-center mb-4">
        <div className="flex items-center justify-center h-12 w-12 rounded-xl bg-[#34b67c]/10 border border-[#34b67c]/20">
          <CheckCircle2 className="h-6 w-6 text-[#34b67c]" />
        </div>
      </div>
      <h2 className="text-lg font-semibold text-text-primary mb-2">
        You&apos;re all set!
      </h2>
      <p className="text-xs text-text-secondary max-w-sm mx-auto leading-relaxed">
        Your security operations center is ready. Head to the dashboard to
        connect your first application and start monitoring.
      </p>
    </div>
  );
}
