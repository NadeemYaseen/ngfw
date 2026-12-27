import { createContext, useContext } from 'react'
import type { ApplianceConfig, PatchOp } from '../../api/appconfig'
import type { Problem } from '../../api/types'
import { useOptionalAuth } from '../../auth/AuthProvider'
import { t } from '../../i18n'

/**
 * Where the policy pages read and write their policy (ADR-0162). Without a source they edit
 * the appliance's working configuration, as always. Gencore Central provides one to edit a
 * policy package with the same pages: the package is the policy, a template supplies the
 * interface and link names, and saving stores the package.
 */
export interface PolicySource {
  /** The document the pages read: `policy` is what they edit. */
  config: ApplianceConfig
  problems: Problem[]
  /** Applies the pages' JSON Patch (paths under /policy) and stores the result. */
  patch: (ops: PatchOp[]) => Promise<void>
  canEdit: boolean
  /** Objects of the package's libraries (ADR-0161): offered by the pickers, never saved. */
  libraryObjects?: LibraryObjects
}

/** Object names that come from shared libraries, by kind. */
export interface LibraryObjects {
  address: string[]
  service: string[]
  app: string[]
  schedule: string[]
}

const noLibraryObjects: LibraryObjects = { address: [], service: [], app: [], schedule: [] }

/** The names the pickers add to the policy's own objects: none on the appliance. */
export function useLibraryObjects(): LibraryObjects {
  return usePolicySource()?.libraryObjects ?? noLibraryObjects
}

export const PolicySourceContext = createContext<PolicySource | null>(null)

export function usePolicySource(): PolicySource | null {
  return useContext(PolicySourceContext)
}

/**
 * An appliance permission, as the policy pages ask for it. Under a Central source only editing
 * is answered (by the source); the appliance's live data (rule hits, bandwidth, the URL
 * category catalogue) is not there.
 */
export function usePolicyAccess(perm: string): boolean {
  const src = usePolicySource()
  const auth = useOptionalAuth()
  if (src) return perm === 'config:write' && src.canEdit
  return auth?.can(perm) ?? false
}

/** The save button's label: the appliance saves to its candidate, Central stores the package. */
export function useSaveLabel(): string {
  return usePolicySource() ? t('central.packagePolicy.save') : t('network.saveToCandidate')
}
