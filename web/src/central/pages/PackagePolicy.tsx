import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { Link, NavLink, Outlet, useParams } from 'react-router'
import type { ApplianceConfig, PatchOp } from '../../api/appconfig'
import { applyPatch } from '../../api/jsonpatch'
import type { Policy } from '../../api/policy'
import { Alert, Badge, PageHeader, Select } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { PolicySourceContext } from '../../pages/policy/source'
import type { LibraryObjects, PolicySource } from '../../pages/policy/source'
import { errorMessage } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import { useCentralAuth } from '../auth'

const SECTIONS: Array<{ to: string; key: MessageKey; end?: boolean }> = [
  { to: '', key: 'policy.rules', end: true },
  { to: 'zones', key: 'policy.zones' },
  { to: 'objects', key: 'policy.objects' },
  { to: 'nat', key: 'policy.nat' },
  { to: 'wan-routes', key: 'policy.wanRoutes' },
]

/**
 * A policy package edited with the appliance's policy pages (UI-08, ADR-0162). The package is
 * the policy; a template supplies the interface and WAN link names the pages offer. Each save
 * stores a new package revision, refused when someone saved meanwhile.
 */
export function PackagePolicy() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const pkg = useQuery({ queryKey: ['central', 'package', id], queryFn: () => api.getPackage(id) })
  const templates = useQuery({ queryKey: ['central', 'templates'], queryFn: api.templates })
  const libraries = useQuery({ queryKey: ['central', 'libraries'], queryFn: api.libraries })
  const [tplID, setTplID] = useState('')
  const tpl = templates.data?.find((x) => x.id === tplID) ?? templates.data?.[0]
  const p = pkg.data
  const source = useMemo<PolicySource | null>(() => {
    if (!p) return null
    const base = (tpl?.document ?? {}) as ApplianceConfig
    const libraryObjects: LibraryObjects = { address: [], service: [], app: [], schedule: [] }
    for (const lid of p.libraries) {
      const doc = (libraries.data?.find((x) => x.id === lid)?.document ?? {}) as Record<
        string,
        Array<{ name: string }> | undefined
      >
      const names = (k: string) => (doc[k] ?? []).map((o) => o.name)
      libraryObjects.address.push(...names('address_objects'))
      libraryObjects.service.push(...names('service_objects'))
      libraryObjects.app.push(...names('app_objects'))
      libraryObjects.schedule.push(...names('schedules'))
    }
    return {
      config: { ...base, policy: p.document as Policy },
      problems: [],
      canEdit: can(me, 'operator'),
      libraryObjects,
      patch: async (ops: PatchOp[]) => {
        if (ops.some((o) => !o.path.startsWith('/policy/') && o.path !== '/policy')) {
          throw new Error(t('central.packagePolicy.outsidePolicy'))
        }
        const next = applyPatch({ policy: p.document }, ops)
        const saved = await api.savePackage(p.id, {
          name: p.name,
          description: p.description,
          document: next.policy,
          libraries: p.libraries,
          base_revision: p.revision,
        })
        qc.setQueryData(['central', 'package', id], saved)
        void qc.invalidateQueries({ queryKey: ['central', 'packages'] })
      },
    }
  }, [p, tpl, me, qc, id, libraries.data])
  const libNames = (p?.libraries ?? [])
    .map((l) => libraries.data?.find((x) => x.id === l)?.name ?? l)
    .join(', ')
  const base = `/config/packages/${id}/policy`
  return (
    <>
      <PageHeader
        title={p?.name ?? t('common.loading')}
        subtitle={
          <>
            <Link to="/config">{t('central.config.packages')}</Link>{' '}
            {p && (
              <Badge tone="neutral">{t('central.packagePolicy.revision', { n: p.revision })}</Badge>
            )}
          </>
        }
        actions={
          (templates.data ?? []).length > 0 && (
            <Select
              label={t('central.packagePolicy.template')}
              hint={t('central.packagePolicy.templateHint')}
              value={tpl?.id ?? ''}
              onChange={(e) => setTplID(e.target.value)}
              options={(templates.data ?? []).map((x) => ({ value: x.id, label: x.name }))}
            />
          )
        }
      />
      {pkg.isError && <Alert tone="danger">{errorMessage(pkg.error)}</Alert>}
      {libNames && (
        <p className="gc-note">{t('central.packagePolicy.libraries', { names: libNames })}</p>
      )}
      <nav className="gc-subnav" aria-label={t('policy.sections')}>
        {SECTIONS.map((s) => (
          <NavLink
            key={s.to}
            to={s.to ? `${base}/${s.to}` : base}
            end={s.end}
            className={({ isActive }) => (isActive ? 'is-active' : undefined)}
          >
            {t(s.key)}
          </NavLink>
        ))}
      </nav>
      {source && (
        <PolicySourceContext.Provider value={source}>
          <Outlet />
        </PolicySourceContext.Provider>
      )}
    </>
  )
}
