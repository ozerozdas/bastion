import { useSyncExternalStore } from 'react'

import { SettingSection } from './setting-section'
import { InfoTip } from './ui/info-tip'
import { languageOptions, setLanguage, useLanguage, useT } from '../lib/i18n'
import {
  fontFamilyOptions,
  fontSizeOptions,
  layoutOptions,
  modeOptions,
  setLayout,
  storedLayout,
  type LayoutStyle,
  setFontFamily,
  setFontSize,
  setMode,
  setTheme,
  setWidth,
  storedFontFamily,
  storedFontSize,
  storedMode,
  storedTheme,
  storedWidth,
  subscribeAppearance,
  themeOptions,
  widthOptions,
  type FontFamily,
} from '../lib/theme'
import { cn } from '../lib/utils'

const choiceClass =
  'h-7 rounded-md border px-2.5 text-[0.8125rem] transition-colors'
const choiceOn = 'border-accent bg-accent text-accent-fg'
const choiceOff =
  'border-border-strong bg-surface text-muted hover:bg-hover hover:text-fg'

/**
 * LayoutPreview is a small wireframe of a layout: a narrow icon rail with a
 * top bar, or the wide sidebar. Drawn in the current palette's colours.
 */
function LayoutPreview({ layout }: { layout: LayoutStyle }) {
  const rail = layout === 'rail'
  return (
    <svg
      aria-hidden="true"
      width="64"
      height="44"
      viewBox="0 0 64 44"
      className="shrink-0 rounded border border-border-subtle bg-sidebar"
    >
      <rect
        x={rail ? 10 : 20}
        y="3"
        width={rail ? 51 : 41}
        height="38"
        rx="3"
        className="fill-surface"
      />
      {rail ? (
        <>
          {[8, 15, 22, 29].map((y) => (
            <rect key={y} x="3" y={y} width="5" height="5" rx="1.5" className="fill-faint" />
          ))}
          <rect x="10" y="3" width="51" height="7" rx="3" className="fill-hover" />
          <rect x="14" y="5" width="16" height="3" rx="1.5" className="fill-faint" />
        </>
      ) : (
        [8, 13, 18, 23, 28].map((y) => (
          <rect key={y} x="4" y={y} width="13" height="2.5" rx="1" className="fill-faint" />
        ))
      )}
      <rect x={rail ? 15 : 25} y="15" width="20" height="3" rx="1.5" className="fill-accent" />
    </svg>
  )
}

/**
 * AppearanceSettings is the Appearance tab (#142, #143): layout, theme family,
 * light/dark mode, font family, font size and the interface language. Every
 * change is stored and applied at once, so the dialog itself is the live
 * preview.
 */
export function AppearanceSettings() {
  const t = useT()
  const language = useLanguage()
  const theme = useSyncExternalStore(subscribeAppearance, storedTheme)
  const mode = useSyncExternalStore(subscribeAppearance, storedMode)
  const family = useSyncExternalStore(subscribeAppearance, storedFontFamily)
  const size = useSyncExternalStore(subscribeAppearance, storedFontSize)
  const width = useSyncExternalStore(subscribeAppearance, storedWidth)
  const layout = useSyncExternalStore(subscribeAppearance, storedLayout)

  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <div className="sm:col-span-2">
        <SettingSection title={t('appearance.layout.title')}>
          <div
            role="radiogroup"
            aria-label={t('appearance.layout.title')}
            className="mt-1 grid grid-cols-2 gap-2"
          >
            {layoutOptions.map((option) => (
              <label
                key={option.value}
                className={cn(
                  'flex cursor-pointer items-center gap-3 rounded-md border bg-bg p-2 transition-colors',
                  'has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-muted',
                  layout === option.value
                    ? 'border-accent bg-hover'
                    : 'border-border-subtle hover:bg-hover',
                )}
              >
                <input
                  type="radio"
                  name="appearance-layout"
                  value={option.value}
                  checked={layout === option.value}
                  onChange={() => setLayout(option.value)}
                  className="sr-only"
                />
                <LayoutPreview layout={option.value} />
                <span className="flex min-w-0 flex-col gap-0.5">
                  <span className="text-[0.8125rem] font-medium">
                    {t(option.labelKey)}
                  </span>
                  <span className="text-[0.6875rem] leading-snug text-muted">
                    {t(option.hintKey)}
                  </span>
                </span>
              </label>
            ))}
          </div>
        </SettingSection>
      </div>

      <div className="sm:col-span-2">
        <SettingSection title={t('appearance.theme.title')}>
          <div
            role="radiogroup"
            aria-label={t('appearance.theme.aria')}
            className="mt-1 grid grid-cols-2 gap-2 sm:grid-cols-3"
          >
            {themeOptions.map((option) => (
              <label
                key={option.value}
                className={cn(
                  'flex cursor-pointer flex-col gap-1.5 rounded-md border bg-bg p-2 transition-colors',
                  'has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-muted',
                  theme === option.value
                    ? 'border-accent bg-hover'
                    : 'border-border-subtle hover:bg-hover',
                )}
              >
                <input
                  type="radio"
                  name="appearance-theme"
                  value={option.value}
                  checked={theme === option.value}
                  onChange={() => setTheme(option.value)}
                  className="sr-only"
                />
                <span
                  aria-hidden="true"
                  className="theme-swatch"
                  data-theme-preview={option.value}
                >
                  <span
                    className="theme-swatch-half"
                    data-swatch-mode="light"
                  />
                  <span className="theme-swatch-half" data-swatch-mode="dark" />
                </span>
                <span className="text-[0.8125rem] font-medium">
                  {t(option.labelKey)}
                </span>
                <span className="text-[0.6875rem] leading-snug text-muted">
                  {t(option.hintKey)}
                </span>
              </label>
            ))}
          </div>
        </SettingSection>
      </div>

      <SettingSection
        title={t('appearance.mode.title')}
        tip={
          <InfoTip
            label={t('appearance.mode.hintAria')}
            content={t('appearance.mode.hint')}
          />
        }
      >
        <div
          role="group"
          aria-label={t('appearance.mode.aria')}
          className="mt-0.5 flex gap-1"
        >
          {modeOptions.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={mode === option.value}
              onClick={() => setMode(option.value)}
              className={cn(
                choiceClass,
                mode === option.value ? choiceOn : choiceOff,
              )}
            >
              {t(option.labelKey)}
            </button>
          ))}
        </div>
      </SettingSection>

      <SettingSection
        title={t('appearance.fontFamily.title')}
        tip={
          <InfoTip
            label={t('appearance.fontFamily.hintAria')}
            content={t('appearance.fontFamily.hint')}
          />
        }
      >
        <select
          aria-label={t('appearance.fontFamily.aria')}
          value={family}
          onChange={(event) =>
            setFontFamily(event.target.value as FontFamily)
          }
          className="mt-0.5 h-8 w-full rounded-md border border-border-strong bg-surface px-2.5 text-[0.8125rem] text-fg"
        >
          {fontFamilyOptions.map((option) => (
            <option key={option.value} value={option.value}>
              {t(option.labelKey)}
            </option>
          ))}
        </select>
      </SettingSection>

      <SettingSection title={t('appearance.fontSize.title')}>
        <div
          role="group"
          aria-label={t('appearance.fontSize.aria')}
          className="mt-0.5 flex gap-1"
        >
          {fontSizeOptions.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={size === option.value}
              onClick={() => setFontSize(option.value)}
              className={cn(
                choiceClass,
                size === option.value ? choiceOn : choiceOff,
              )}
            >
              {t(option.labelKey)}
            </button>
          ))}
        </div>
      </SettingSection>

      <SettingSection title={t('appearance.width.title')}>
        <div
          role="group"
          aria-label={t('appearance.width.title')}
          className="mt-0.5 flex gap-1"
        >
          {widthOptions.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={width === option.value}
              onClick={() => setWidth(option.value)}
              className={cn(
                choiceClass,
                width === option.value ? choiceOn : choiceOff,
              )}
            >
              {t(option.labelKey)}
            </button>
          ))}
        </div>
      </SettingSection>

      <SettingSection
        title={t('appearance.language.title')}
        tip={
          <InfoTip
            label={t('appearance.language.hintAria')}
            content={t('appearance.language.hint')}
          />
        }
      >
        <select
          aria-label={t('appearance.language.aria')}
          value={language}
          onChange={(event) => setLanguage(event.target.value)}
          className="mt-0.5 h-8 w-full rounded-md border border-border-strong bg-surface px-2.5 text-[0.8125rem] text-fg"
        >
          {languageOptions.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </SettingSection>
    </div>
  )
}
