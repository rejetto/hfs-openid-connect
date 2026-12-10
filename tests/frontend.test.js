const { test } = require('node:test')
const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { runInNewContext } = require('node:vm')

const plugin = require('../dist/plugin')
for (const admin of [false, true]) test((admin ? 'Admin' : 'Frontend') + ' login button', () => {
    const script = admin ? plugin.admin_js : plugin.frontend_js
    const path = admin ? '/~/admin/' : '/folder/'
    const hash = '#/plugins'
    const selector = admin ? 'input[name="allow_session_ip_change"]' : '#allow_session_ip_change input'
    let render, destination, checked = true
    runInNewContext(readFileSync(require.resolve('../dist/public/' + script), 'utf8'), {
        URL,
        HFS: {
            admin: admin ? { components: { Button: 'MuiButton' } } : undefined,
            prefixUrl: '/internal',
            getPluginConfig: () => admin ? { buttonLabel: 'Keycloak' } : {},
            onEvent(name, callback) { assert.equal(name, 'beforeLogin'); render = callback },
            h: (tag, props, ...children) => ({ tag, props, children }),
        },
        document: { querySelector(actual) { assert.equal(actual, selector); return { checked } } },
        location: { pathname: '/internal' + path, hash, origin: 'https://files.example', assign(url) { destination = new URL(url) } },
    })
    const button = render().children[0]
    assert.equal(button.tag, admin ? 'MuiButton' : 'button')
    let stopped = false
    button.props.onKeyDown({ key: 'Enter', stopPropagation() { stopped = true } })
    assert.equal(stopped, admin)
    assert.equal(button.props.type, 'button')
    assert.equal(button.props.style.width, '100%')
    assert.equal(button.children[0].tag, 'svg')
    assert.equal(button.children[0].props['aria-hidden'], true)
    assert.equal(button.children[1], admin ? 'Keycloak' : 'OpenID Connect')
    button.props.onClick()
    assert.equal(destination.origin, 'https://files.example')
    assert.equal(destination.pathname, '/internal/~/openid-connect/login')
    assert.equal(destination.searchParams.get('returnTo'), path + (admin ? hash : ''))
    assert.equal(destination.searchParams.get('allow_session_ip_change'), '1')
    checked = false
    button.props.onClick()
    assert.equal(destination.searchParams.has('allow_session_ip_change'), false)
})
