'use strict'
/* eslint no-unused-expressions: "off" */

const expect = require('chai').expect
const EpoClient = require('..').EpoClient

function createMockDxlClient () {
  const registered = {}
  return {
    registered,
    addEventCallback: function (topic, cb) {
      registered[topic] = registered[topic] || []
      registered[topic].push(cb)
    },
    removeEventCallback: function (topic, cb) {
      const list = registered[topic]
      if (list) {
        const idx = list.indexOf(cb)
        if (idx >= 0) {
          list.splice(idx, 1)
        }
      }
    }
  }
}

describe('EpoClient event callbacks', function () {
  it('scopes callback wrappers per topic and client instance without mutating callback', function () {
    const dxlClient1 = createMockDxlClient()
    const dxlClient2 = createMockDxlClient()
    const epoClient1 = new EpoClient(dxlClient1, 'epo1')
    const epoClient2 = new EpoClient(dxlClient2, 'epo2')

    const sharedCallback = function () {}
    const topic1 = '/mcafee/event/epo/threat/response'
    const topic2 = '/custom/epo/threat/topic'

    epoClient1.addThreatEventCallback(sharedCallback, topic1)
    epoClient1.addThreatEventCallback(sharedCallback, topic2)
    epoClient2.addThreatEventCallback(sharedCallback, topic1)

    expect(sharedCallback._dxlWrapper).to.be.undefined
    expect(dxlClient1.registered[topic1]).to.have.lengthOf(1)
    expect(dxlClient1.registered[topic2]).to.have.lengthOf(1)
    expect(dxlClient2.registered[topic1]).to.have.lengthOf(1)

    epoClient1.removeThreatEventCallback(sharedCallback, topic1)
    expect(dxlClient1.registered[topic1]).to.be.empty
    expect(dxlClient1.registered[topic2]).to.have.lengthOf(1)
    expect(dxlClient2.registered[topic1]).to.have.lengthOf(1)

    epoClient1.removeThreatEventCallback(sharedCallback, topic2)
    expect(dxlClient1.registered[topic2]).to.be.empty

    epoClient2.removeThreatEventCallback(sharedCallback, topic1)
    expect(dxlClient2.registered[topic1]).to.be.empty
  })

  it('ignores malformed or non-object threat event payloads without throwing', function () {
    const dxlClient = createMockDxlClient()
    const epoClient = new EpoClient(dxlClient, 'epo1')
    const received = []
    const topic = '/mcafee/event/epo/threat/response'

    epoClient.addThreatEventCallback(function (payload) {
      received.push(payload)
    }, topic)

    const wrapper = dxlClient.registered[topic][0]
    expect(function () {
      wrapper({ payload: Buffer.from('not-json') })
      wrapper({ payload: Buffer.from('null') })
      wrapper({ payload: Buffer.from('"string"') })
      wrapper({ payload: Buffer.from('[1, 2]') })
      wrapper({ payload: Buffer.from('{"eventId": 1}') })
    }).to.not.throw()

    expect(received).to.deep.equal([{ eventId: 1 }])
  })

  it('rejects invalid command names in runCommand', function () {
    const dxlClient = createMockDxlClient()
    const epoClient = new EpoClient(dxlClient, 'epo1')
    const invalidNames = ['', 'system/find', 'system.#', 'system.+', 'system.find\0']
    invalidNames.forEach(function (badName) {
      expect(function () {
        epoClient.runCommand(badName, {})
      }).to.throw(TypeError)
    })
  })

  it('accepts omitted options in runCommand without throwing TypeError', function () {
    const dxlClient = createMockDxlClient()
    let sent = null
    dxlClient.asyncRequest = function (request) {
      sent = request
    }
    const epoClient = new EpoClient(dxlClient, 'epo1')
    epoClient._epoServiceDetermined = true
    expect(function () {
      epoClient.runCommand('core.help')
    }).to.not.throw()
    expect(sent).to.not.be.null
  })
})
