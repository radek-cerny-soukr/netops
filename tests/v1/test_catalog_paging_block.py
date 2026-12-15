import asyncio
import json
from unittest import TestCase, mock
from fastmcp import Client
from fastmcp.exceptions import ToolError
from netops_helper import server, proxy, engine
from netops_helper.read_policy import public_query_catalog, public_query_metadata, normalize_platform

class CatalogPagingBlock(TestCase):
    # arguments of the exact input schema that are refused, with the parts of the refusal that name the cause
    BAD_ARGUMENTS=(({'offset':True},('offset','[type=int_type')),({'limit':True},('limit','[type=int_type')),
                   ({'offset':-1},('offset','[type=greater_than_equal')),({'offset':'1'},('offset','[type=int_type')),
                   ({'limit':0},('limit','[type=greater_than_equal')),({'limit':101},('limit','[type=less_than_equal')),
                   ({'query_prefix':'a;execute'},('invalid catalogue page or filter',)),
                   ({'query_prefix':'x'*65},('invalid catalogue page or filter',)),
                   ({'platform':3},('platform','[type=string_type')),
                   ({'target':'fixture'},('target','[type=unexpected_keyword_argument')))

    async def expect_tool_error(self,client,arguments,*fragments,valid=None):
        """The call is refused by the server with a tool error that names the cause; a failure of the connection or
        any other exception is not that refusal. The next valid call on the same client must then succeed."""
        with self.assertRaises(ToolError) as caught:
            await client.call_tool('read_query_catalog',arguments)
        for fragment in fragments:
            self.assertIn(fragment,str(caught.exception))
        result=await client.call_tool('read_query_catalog',valid or {'limit':3})
        self.assertFalse(result.is_error)
        self.assertGreater(result.data['returned'],0)
        return result.data

    def test_a_communication_failure_or_a_wrong_cause_is_not_accepted_as_the_refusal(self):
        async def run():
            with self.assertRaises(RuntimeError) as caught:   # a client that is not connected
                await self.expect_tool_error(Client(server.mcp),{'offset':True},'offset')
            self.assertNotIsInstance(caught.exception,ToolError)
            async with Client(server.mcp) as client:
                with self.assertRaises(AssertionError):       # a refusal of another argument
                    await self.expect_tool_error(client,{'offset':True},'limit')
                with self.assertRaises(AssertionError):       # a valid call is no refusal
                    await self.expect_tool_error(client,{'limit':3})
            with mock.patch.object(Client,'call_tool',side_effect=ConnectionError('transport closed')):
                async with Client(server.mcp) as client:
                    with self.assertRaises(ConnectionError):
                        await self.expect_tool_error(client,{'offset':True},'offset')
        asyncio.run(run())

    def test_proxy_mcp_pages_reconstruct_public_catalog_block(self):
        expected=public_query_catalog()
        metadata=public_query_metadata()
        async def run():
            relay=proxy.Proxy()
            observed={};observed_meta={};cursor=0;revision=None;identifier=0
            async with Client(server.mcp) as client:
                tools=await client.list_tools()
                schema=next(t.input_schema for t in tools if t.name=='read_query_catalog')
                self.assertTrue({'platform','query_prefix','offset','limit'}<=set(schema['properties']),
                                'H5_MCP_PAGE_ARGUMENTS_MISSING')
                while True:
                    identifier+=1
                    message={'jsonrpc':'2.0','id':identifier,'method':'tools/call',
                             'params':{'name':'read_query_catalog','arguments':{'offset':cursor,'limit':7}}}
                    wire=relay.request(json.dumps(message).encode())
                    self.assertIsNotNone(wire,'H5_PROXY_PAGES_REQUIRED')
                    params=json.loads(wire)['params']
                    result=await client.call_tool(params['name'],params['arguments'])
                    self.assertFalse(result.is_error)
                    data=result.data
                    answer=relay.response(json.dumps({'jsonrpc':'2.0','id':identifier,'result':{
                        'content':[{'type':'text','text':json.dumps(data)}],
                        'structuredContent':data,'isError':False}}).encode())
                    self.assertIsNotNone(answer)
                    forwarded=json.loads(answer)["result"]
                    self.assertEqual(forwarded["structuredContent"],data)
                    self.assertEqual(json.loads(forwarded["content"][0]["text"]),data)
                    self.assertEqual(data['offset'],cursor)
                    self.assertEqual(data['returned'],sum(len(v) for v in data['queries'].values()))
                    self.assertLessEqual(data['returned'],7)
                    self.assertLessEqual(len(json.dumps(data,separators=(',',':')).encode()),48000)
                    if revision is None:revision=data['catalog_sha256']
                    self.assertEqual(data['catalog_sha256'],revision)
                    for platform,queries in data['queries'].items():
                        target=observed.setdefault(platform,{})
                        self.assertFalse(set(target)&set(queries),'H5_DUPLICATE_PAGE_ROWS')
                        target.update(queries)
                        observed_meta.setdefault(platform,{}).update(data['query_metadata'][platform])
                    if data['next_offset'] is None:break
                    self.assertEqual(data['next_offset'],cursor+data['returned'])
                    self.assertGreater(data['returned'],0)
                    cursor=data['next_offset']
                self.assertEqual(data['total'],sum(len(v) for v in expected.values()))
            self.assertEqual(observed,expected,'H5_CATALOG_ROWS_LOST')
            self.assertEqual(observed_meta,metadata,'H5_CATALOG_METADATA_LOST')
        with mock.patch.object(proxy.Proxy,'_target',side_effect=AssertionError('H5_DEVICE_ACCESS')),mock.patch.object(
                engine,'read_from_device',side_effect=AssertionError('H5_DEVICE_ACCESS')):
            asyncio.run(run())

    def test_filters_default_page_and_refusal_block(self):
        async def run():
            async with Client(server.mcp) as client:
                default=(await client.call_tool('read_query_catalog',{})).data
                self.assertIn('next_offset',default,'H5_DEFAULT_PAGE_REQUIRED')
                self.assertLessEqual(default['returned'],25)
                terminal=(await client.call_tool('read_query_catalog',{'offset':default['total']})).data
                self.assertEqual((terminal['returned'],terminal['next_offset']),(0,None))
                platform=normalize_platform('fortios')
                params={'platform':'fortios','query_prefix':'system_','limit':100}
                data=(await client.call_tool('read_query_catalog',params)).data
                expected={n:v for n,v in public_query_catalog()[platform].items() if n.startswith('system_')}
                self.assertEqual(data['queries'],{platform:expected} if expected else {})
                self.assertEqual(data['total'],len(expected))
                self.assertEqual(data['catalog_sha256'],default['catalog_sha256'])
                empty=(await client.call_tool('read_query_catalog',{'query_prefix':'zzzz_unmatched'})).data
                self.assertEqual((empty['total'],empty['returned'],empty['queries'],empty['next_offset']),(0,0,{},None))
                for bad,fragments in ((({'offset':1000000}),('catalogue offset is beyond the filtered result',)),
                                      ({'platform':'unmeasured_platform'},('unknown catalogue platform',))):
                    with self.subTest(arguments=bad):
                        await self.expect_tool_error(client,bad,*fragments)
                for bad,fragments in self.BAD_ARGUMENTS:
                    with self.subTest(arguments=bad),self.assertRaises(proxy.ToolArgumentsError) as caught:
                        proxy.Proxy._validate_tool_arguments('read_query_catalog',bad)
                    self.assertEqual(caught.exception.code,-32602)
                    with self.subTest(module_arguments=bad):
                        await self.expect_tool_error(client,bad,*fragments)
        asyncio.run(run())

    def test_an_oversized_entry_is_refused_with_the_exact_type_and_message_by_the_layer_that_raises_it(self):
        # The FastMCP client carries no JSON-RPC code of a tool refusal (only ToolError and its text), and the size
        # refusal is no argument error of the proxy (-32602 belongs to its validator, tested above). The type and the
        # message are therefore fixed where the refusal is made (ValueError of the payload) and where it is turned
        # into the tool error (the tool wrapper), without a client.
        message='one catalogue entry exceeds the page byte limit'
        catalog={'fortinet':{'query_0000':[],'query_0001':[]}}
        metadata={'fortinet':{n:{'description':'x'*48000 if n=='query_0000' else 'small','command_template':'get fixture',
                                 'parameters':{},'high_volume':False} for n in catalog['fortinet']}}
        with mock.patch.object(server,'public_query_catalog',return_value=catalog),mock.patch.object(
                server,'public_query_metadata',return_value=metadata):
            with self.assertRaises(Exception) as raised:
                server._query_catalog_payload(offset=0,limit=100)
            self.assertIs(type(raised.exception),ValueError)
            self.assertEqual(str(raised.exception),message)
            with self.assertRaises(Exception) as wrapped:
                getattr(server.read_query_catalog,'fn',server.read_query_catalog)(offset=0,limit=100)
            self.assertIs(type(wrapped.exception),ToolError)
            self.assertEqual(str(wrapped.exception),message)
            self.assertIs(type(wrapped.exception.__cause__),ValueError)
            # the page after the oversized entry is a valid call on the same layer
            page=server._query_catalog_payload(offset=1,limit=100)
            self.assertEqual((page['returned'],page['offset']),(1,1))

    def test_large_metadata_byte_budget_preserves_all_rows_block(self):
        catalog={'fortinet':{'query_'+str(i).zfill(4):[] for i in range(200)}}
        metadata={'fortinet':{n:{'description':'public metadata '*250,'command_template':'get fixture',
                                 'parameters':{},'high_volume':False} for n in catalog['fortinet']}}
        async def run():
            seen={};cursor=0
            async with Client(server.mcp) as client:
                while True:
                    result=await client.call_tool('read_query_catalog',{'offset':cursor,'limit':100})
                    data=result.data
                    self.assertLessEqual(len(json.dumps(data,separators=(',',':')).encode()),48000)
                    self.assertLess(data['returned'],100)
                    self.assertGreater(data['returned'],0)
                    seen.update(data['query_metadata']['fortinet'])
                    if data['next_offset'] is None:break
                    self.assertEqual(data['next_offset'],cursor+data['returned'])
                    cursor=data['next_offset']
            self.assertEqual(seen,metadata['fortinet'],'H5_BYTE_CAP_DROPPED_METADATA')
            metadata['fortinet']['query_0000']['description']='x'*48000
            async with Client(server.mcp) as client:
                # the oversized first entry is refused for its size; the page after it is a valid call and passes
                data=await self.expect_tool_error(client,{'offset':0,'limit':100},
                                                  'one catalogue entry exceeds the page byte limit',
                                                  valid={'offset':1,'limit':100})
                self.assertEqual(data['offset'],1)
                self.assertLessEqual(len(json.dumps(data,separators=(',',':')).encode()),48000)
        with mock.patch.object(server,'public_query_catalog',return_value=catalog),mock.patch.object(
                server,'public_query_metadata',return_value=metadata):
            asyncio.run(run())
