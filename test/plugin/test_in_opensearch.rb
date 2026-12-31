# SPDX-License-Identifier: Apache-2.0
#
# The fluent-plugin-opensearch Contributors require contributions made to
# this file be licensed under the Apache-2.0 license or a
# compatible open source license.
#
# Modifications Copyright fluent-plugin-opensearch Contributors. See
# GitHub history for details.
#
# Licensed to Uken Inc. under one or more contributor
# license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright
# ownership. Uken Inc. licenses this file to you under
# the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

require_relative '../helper'
require 'date'
require 'fluent/test/helpers'
require 'json'
require 'fluent/test/driver/input'
require 'flexmock/test_unit'
require 'fluent/plugin/in_opensearch'

class OpenSearchInputTest < Test::Unit::TestCase
  include FlexMock::TestCase
  include Fluent::Test::Helpers

  CONFIG = %[
    tag raw.opensearch
    interval 2
    check_connection false
  ]

  def setup
    Fluent::Test.setup
    @driver = nil
    log = Fluent::Engine.log
    log.out.logs.slice!(0, log.out.logs.length)
    @http_method = :post
  end

  def driver(conf='')
    @driver ||= Fluent::Test::Driver::Input.new(Fluent::Plugin::OpenSearchInput).configure(conf)
  end

  def stub_elastic_info(url="http://localhost:9200/", version="1.2.2")
    body ="{\"version\":{\"number\":\"#{version}\", \"distribution\":\"opensearch\"},\"tagline\":\"The OpenSearch Project: https://opensearch.org/\"}"
    stub_request(:get, url).to_return({:status => 200, :body => body, :headers => { 'Content-Type' => 'json' } })
  end

  def sample_response(index_name="fluentd")
    {
      "took"=>4,
      "timed_out"=>false,
      "_shards"=>{
        "total"=>2,
        "successful"=>2,
        "skipped"=>0,
        "failed"=>0
      },
      "hits"=>{
        "total"=>{
          "value"=>1,
          "relation"=>"eq"
        },
        "max_score"=>1,
        "hits"=>[
          {
            "_index"=>"#{index_name}-2019.11.14",
            "_type"=>"_doc",
            "_id"=>"MJ_faG4B16RqUMOji_nH",
            "_score"=>1,
            "_source"=>{
              "message"=>"Hi from Fluentd!",
              "@timestamp"=>"2019-11-14T16:45:10.559841000+09:00"
            }
          }
        ]
      }
    }.to_json
  end

  def stub_search_with_unparsable_timestamp
    response = JSON.parse(sample_response)
    hits = response["hits"]["hits"]
    hits.unshift(hits.first.merge("_source"=>{"message"=>"Hi from Fluentd!", "@timestamp"=>"not a time"}))
    stub_request(@http_method, "http://localhost:9200/fluentd/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: response.to_json,
                headers: {'Content-Type' => 'application/json'})
  end

  def sample_scroll_response
    {
      "_scroll_id"=>"WomkoUKG0QPB679Ulo6TqQgh3pIGRUmrl9qXXGK3EeiQh9rbYNasTkspZQcJ01uz",
      "took"=>0,
      "timed_out"=>false,
      "_shards"=>{
        "total"=>1,
        "successful"=>1,
        "skipped"=>0,
        "failed"=>0
      },
      "hits"=>{
        "total"=>{
          "value"=>7,
          "relation"=>"eq"
        },
        "max_score"=>nil,
        "hits"=>[
          {
            "_index"=>"fluentd-2019.11.14",
            "_type"=>"_doc",
            "_id"=>"MJ_faG4B16RqUMOji_nH",
            "_score"=>1,
            "_source"=>{
              "message"=>"Hi from Fluentd!",
              "@timestamp"=>"2019-11-14T16:45:10.559841000+09:00"
            },
            "sort"=>[0]
          }
        ]
      }
    }.to_json
  end

  def sample_scroll_response_2
    {
      "_scroll_id"=>"WomkoUKG0QPB679Ulo6TqQgh3pIGRUmrl9qXXGK3EeiQh9rbYNasTkspZQcJ01uz",
      "took"=>0,
      "timed_out"=>false,
      "_shards"=>{
        "total"=>1,
        "successful"=>1,
        "skipped"=>0,
        "failed"=>0
      },
      "hits"=>{
        "total"=>{
          "value"=>7,
          "relation"=>"eq"
        },
        "max_score"=>nil,
        "hits"=>[
          {
            "_index"=>"fluentd-2019.11.14",
            "_type"=>"_doc",
            "_id"=>"L5-saG4B16RqUMOjw_kb",
            "_score"=>1,
            "_source"=>{
              "message"=>"Yaaaaaaay from Fluentd!",
              "@timestamp"=>"2019-11-14T15:49:41.112023000+09:00"
            },
            "sort"=>[1]
          }
        ]
      }
    }.to_json
  end

  def sample_scroll_response_terminate
    {
      "_scroll_id"=>"WomkoUKG0QPB679Ulo6TqQgh3pIGRUmrl9qXXGK3EeiQh9rbYNasTkspZQcJ01uz",
      "took"=>1,
      "timed_out"=>false,
      "terminated_early"=>true,
      "_shards"=>{
        "total"=>1,
        "successful"=>1,
        "skipped"=>0,
        "failed"=>0
      },
      "hits"=>{
        "total"=>{
          "value"=>7,
          "relation"=>"eq"
        },
        "max_score"=>nil,
        "hits"=>[]
      }
    }.to_json
  end

  def test_configure
    config = %{
      host     logs.google.com
      port     777
      scheme   https
      path     /es/
      user     john
      password doe
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    expected_query = { "sort" => [ "_doc" ]}
    assert_equal 'logs.google.com', instance.host
    assert_equal 777, instance.port
    assert_equal :https, instance.scheme
    assert_equal '/es/', instance.path
    assert_equal 'john', instance.user
    assert_equal 'doe', instance.password
    assert_equal 'raw.opensearch', instance.tag
    assert_equal :TLSv1_2, instance.ssl_version
    assert_equal 'fluentd', instance.index_name
    assert_equal expected_query, instance.query
    assert_equal '1m', instance.scroll
    assert_equal 1000, instance.size
    assert_equal 1, instance.num_slices
    assert_equal 5, instance.interval
    assert_true instance.repeat
    assert_nil instance.client_key
    assert_nil instance.client_cert
    assert_nil instance.client_chain
    assert_false instance.backend_options.key?(:client_chain)
    assert_nil instance.client_key_pass
    assert_nil instance.ca_file
    assert_false instance.with_transporter_log
    assert_equal :excon, instance.http_backend
    assert_nil instance.sniffer_class_name
    assert_true instance.custom_headers.empty?
    assert_equal ['_index', '_type', '_id'], instance.docinfo_fields
    assert_equal '@metadata', instance.docinfo_target
    assert_false instance.docinfo
  end

  data("seconds" => ["30s", 30],
       "minutes" => ["10m", 600],
       "hours" => ["1h", 3600])
  def test_configure_interval_with_time_unit((interval, expected))
    instance = driver(%[
      tag raw.opensearch
      interval #{interval}
      check_connection false
    ]).instance

    assert_equal(expected, instance.interval)
  end

  def test_configure_client_chain_for_excon
    config = %{
      tag raw.opensearch
      check_connection false
      client_cert /path/to/client.crt
      client_key /path/to/client.key
      client_chain /path/to/intermediate.crt
    }
    instance = driver(config).instance
    assert_equal '/path/to/intermediate.crt', instance.client_chain
    assert_equal({ client_key: '/path/to/client.key',
                   client_cert: '/path/to/client.crt',
                   client_key_pass: nil,
                   client_chain: '/path/to/intermediate.crt' },
                 instance.backend_options)
  end

  def test_single_host_params_and_defaults
    config = %{
      host     logs.google.com
      user     john
      password doe
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    assert_equal 1, instance.get_connection_options[:hosts].length
    host1 = instance.get_connection_options[:hosts][0]

    assert_equal 'logs.google.com', host1[:host]
    assert_equal 9200, host1[:port]
    assert_equal 'http', host1[:scheme]
    assert_equal 'john', host1[:user]
    assert_equal 'doe', host1[:password]
    assert_equal nil, host1[:path]
    assert_equal 'raw.opensearch', instance.tag
  end

  def test_single_host_params_and_defaults_with_escape_placeholders
    config = %{
      host     logs.google.com
      user     %{j+hn}
      password %{d@e}
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    assert_equal 1, instance.get_connection_options[:hosts].length
    host1 = instance.get_connection_options[:hosts][0]

    assert_equal 'logs.google.com', host1[:host]
    assert_equal 9200, host1[:port]
    assert_equal 'http', host1[:scheme]
    assert_equal 'j%2Bhn', host1[:user]
    assert_equal 'd%40e', host1[:password]
    assert_equal nil, host1[:path]
    assert_equal 'raw.opensearch', instance.tag
  end

  def test_legacy_hosts_list
    config = %{
      hosts    host1:50,host2:100,host3
      scheme   https
      path     /es/
      port     123
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    assert_equal 3, instance.get_connection_options[:hosts].length
    host1, host2, host3 = instance.get_connection_options[:hosts]

    assert_equal 'host1', host1[:host]
    assert_equal 50, host1[:port]
    assert_equal 'https', host1[:scheme]
    assert_equal '/es/', host2[:path]
    assert_equal 'host3', host3[:host]
    assert_equal 123, host3[:port]
    assert_equal 'https', host3[:scheme]
    assert_equal '/es/', host3[:path]
    assert_equal 'raw.opensearch', instance.tag
  end

  def test_hosts_list_with_spaces_after_commas
    config = %{
      hosts    host1:50, host2:100 , https://host3:443/es/
      scheme   https
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    hosts = instance.get_connection_options[:hosts]
    assert_equal [['host1', 50], ['host2', 100], ['host3', 443]],
                 hosts.map { |host| [host[:host], host[:port]] }
    assert_equal '/es/', hosts[2][:path]
  end

  def test_hosts_list
    config = %{
      hosts    https://john:password@host1:443/elastic/,http://host2
      path     /default_path
      user     default_user
      password default_password
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    assert_equal 2, instance.get_connection_options[:hosts].length
    host1, host2 = instance.get_connection_options[:hosts]

    assert_equal 'host1', host1[:host]
    assert_equal 443, host1[:port]
    assert_equal 'https', host1[:scheme]
    assert_equal 'john', host1[:user]
    assert_equal 'password', host1[:password]
    assert_equal '/elastic/', host1[:path]

    assert_equal 'host2', host2[:host]
    assert_equal 'http', host2[:scheme]
    assert_equal 'default_user', host2[:user]
    assert_equal 'default_password', host2[:password]
    assert_equal '/default_path', host2[:path]
    assert_equal 'raw.opensearch', instance.tag
  end

  def test_hosts_is_masked_in_the_configuration_dump
    config = Fluent::Config::Element.new(
      'ROOT', '', {
        '@type' => 'opensearch',
        'hosts' => 'https://john:passw0rd@host1:443/elastic/',
        'tag' => 'raw.opensearch',
        'check_connection' => 'false',
      }, [])
    driver(config)

    dump = config.to_masked_element.to_s
    assert_false dump.include?('passw0rd')
    assert_true dump.include?('hosts xxxxxx')
  end

  def test_hosts_list_with_escape_placeholders
    config = %{
      hosts    https://%{j+hn}:%{passw@rd}@host1:443/elastic/,http://host2
      path     /default_path
      user     default_user
      password default_password
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    assert_equal 2, instance.get_connection_options[:hosts].length
    host1, host2 = instance.get_connection_options[:hosts]

    assert_equal 'host1', host1[:host]
    assert_equal 443, host1[:port]
    assert_equal 'https', host1[:scheme]
    assert_equal 'j%2Bhn', host1[:user]
    assert_equal 'passw%40rd', host1[:password]
    assert_equal '/elastic/', host1[:path]

    assert_equal 'host2', host2[:host]
    assert_equal 'http', host2[:scheme]
    assert_equal 'default_user', host2[:user]
    assert_equal 'default_password', host2[:password]
    assert_equal '/default_path', host2[:path]
    assert_equal 'raw.opensearch', instance.tag
  end

  def test_hosts_list_with_empty_element
    config = %{
      hosts    127.0.0.1:9200,,127.0.0.1:9201
      tag      raw.opensearch
    }
    error = assert_raise(Fluent::ConfigError) {
      driver(config)
    }
    assert_match(/'hosts'/, error.message)
  end

  def test_hosts_list_with_trailing_comma
    config = %{
      hosts    127.0.0.1:9200,
      tag      raw.opensearch
      check_connection false
    }
    instance = driver(config).instance

    assert_equal ['127.0.0.1'], instance.get_connection_options[:hosts].map { |host| host[:host] }
  end

  def test_client_is_rebuilt_when_only_the_port_changes
    instance = driver(CONFIG).instance

    client = instance.client("localhost:9200")
    assert_same(client, instance.client("localhost:9200"))

    rebuilt = instance.client("localhost:9201")
    assert_not_same(client, rebuilt)
    assert_equal(9201, rebuilt.transport.transport.hosts.first[:port])
  end

  data("path in hosts" => ["hosts http://localhost:9200/os/", "http://localhost:9200/os/"],
       "path parameter" => ["path /os/", "http://localhost:9200/os/"],
       "no path" => ["hosts http://localhost:9200", "http://localhost:9200/"])
  def test_check_connection_pings_host_path((host_config, ping_url))
    stub_request(:any, "http://localhost:9200/").to_return(status: 404)
    stub_elastic_info(ping_url)
    ping = stub_request(:head, ping_url).to_return(status: 200)

    instance = driver(%[
      tag raw.opensearch
      #{host_config}
    ]).instance

    assert_equal(1, instance.get_connection_options[:hosts].size)
    assert_requested(ping)
  end

  def test_check_connection_sends_custom_headers
    ping_url = "http://localhost:9200/os/"
    stub_request(:any, ping_url).to_return(status: 401)
    stub_request(:any, ping_url).with(headers: { 'X-Auth' => 'secret' }).
      to_return(status: 200,
                body: '{"version":{"number":"2.19.1","distribution":"opensearch"}}',
                headers: { 'Content-Type' => 'application/json' })

    instance = driver(%[
      tag raw.opensearch
      hosts http://localhost:9200/os
      custom_headers {"X-Auth":"secret"}
    ]).instance

    assert_equal(1, instance.get_connection_options[:hosts].size)
    assert_equal({ 'X-Auth' => 'secret' }, instance.custom_headers)
  end

  data("integer value" => ['{"X-Tenant-Id":1}', { 'X-Tenant-Id' => '1' }],
       "boolean value" => ['{"X-Internal":true}', { 'X-Internal' => 'true' }],
       "gzip" => ['{"Accept-Encoding":"gzip"}', {}],
       "deflate" => ['{"Accept-Encoding":"deflate"}', {}],
       "X-Content-Type-Options" => ['{"X-Content-Type-Options":"nosniff"}', { 'X-Content-Type-Options' => 'nosniff' }])
  def test_check_connection_accepts_headers_used_by_search((custom_headers, sent_headers))
    ping_url = "http://localhost:9200/"
    info = '{"version":{"number":"2.19.1","distribution":"opensearch"}}'
    json = { 'Content-Type' => 'application/json' }
    stub_request(:any, ping_url).to_return(status: 400)
    stub_request(:any, ping_url).with(headers: json).
      to_return(status: 200, body: info, headers: json)
    { 'gzip' => Zlib.gzip(info), 'deflate' => Zlib.deflate(info) }.each do |encoding, body|
      stub_request(:any, ping_url).with(headers: json.merge('Accept-Encoding' => encoding)).
        to_return(status: 200, body: body, headers: json.merge('Content-Encoding' => encoding))
    end

    instance = driver(%[
      tag raw.opensearch
      hosts http://localhost:9200
      custom_headers #{custom_headers}
    ]).instance

    assert_equal(1, instance.get_connection_options[:hosts].size)
    assert_requested(:get, ping_url, headers: json.merge(sent_headers))
    assert_requested(:head, ping_url, headers: json.merge(sent_headers))
  end

  def test_check_connection_failure_logs_host_path
    stub_request(:any, "http://localhost:9200/").to_return(status: 404)
    stub_elastic_info("http://localhost:9200/os/")
    stub_request(:head, "http://localhost:9200/os/").to_return(status: 403)

    d = driver(%[
      tag raw.opensearch
      hosts http://localhost:9200/os
    ])

    assert_empty(d.instance.get_connection_options[:hosts])
    assert_include(d.logs.join, "Failed to connect to http://localhost:9200/os: ")
  end

  def test_emit_with_check_connection_and_path_in_hosts
    stub_request(:any, "http://localhost:9200/").to_return(status: 404)
    stub_elastic_info("http://localhost:9200/os/")
    stub_request(:head, "http://localhost:9200/os/").to_return(status: 200)
    stub_request(@http_method, "http://localhost:9200/os/fluentd/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_response.to_s,
                headers: {'Content-Type' => 'application/json'})

    driver(%[
      tag raw.opensearch
      interval 2
      hosts http://localhost:9200/os
      retry_forever false
      retry_max_times 0
    ])
    driver.run(expect_emits: 1, timeout: 10)
    expected = {"message"    => "Hi from Fluentd!",
                "@timestamp" => "2019-11-14T16:45:10.559841000+09:00"}
    event = driver.events.map {|e| e.last}.last
    assert_equal expected, event
  end

  data("path in hosts" => ["hosts http://localhost:9200/os/", "/os"],
       "path parameter" => ["path /os/", "/os"],
       "root path" => ["path /", ""])
  def test_search_with_trailing_slash((host_config, path))
    url = "http://localhost:9200#{path}"
    stub_elastic_info("#{url}/")
    stub_elastic_info("#{url}//")
    search = stub_request(@http_method, "#{url}/fluentd/_search?scroll=1m&size=1000").
      to_return(status: 200, body: sample_response,
                headers: {'Content-Type' => 'application/json'})

    d = driver(CONFIG + "#{host_config}\n")
    client = d.instance.client
    assert_same(client, d.instance.client)
    d.run(expect_emits: 1, timeout: 10)

    assert_requested(search)
  end

  def test_client_trims_trailing_slashes_of_every_host
    client = driver(CONFIG + "hosts http://localhost:9200/a//,http://localhost:9201/b/,http://localhost:9202/\n").instance.client

    assert_equal(['/a', '/b', ''], client.transport.transport.hosts.map { |host| host.fetch(:path) })
  end

  def test_emit
    stub_request(@http_method, "http://localhost:9200/fluentd/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_response.to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_elastic_info

    driver(CONFIG)
    driver.run(expect_emits: 1, timeout: 10)
    expected = {"message"    => "Hi from Fluentd!",
                "@timestamp" => "2019-11-14T16:45:10.559841000+09:00"}
    event = driver.events.map {|e| e.last}.last
    assert_equal expected, event
  end

  def test_emit_with_custom_index_name
    index_name = "logstash"
    stub_request(@http_method, "http://localhost:9200/#{index_name}/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_response(index_name).to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_elastic_info

    driver(CONFIG + %[index_name #{index_name}])
    driver.run(expect_emits: 1, timeout: 10)
    expected = {"message"    => "Hi from Fluentd!",
                "@timestamp" => "2019-11-14T16:45:10.559841000+09:00"}
    event = driver.events.map {|e| e.last}.last
    assert_equal expected, event
  end

  def test_emit_with_parse_timestamp
    index_name = "fluentd"
    stub_request(@http_method, "http://localhost:9200/#{index_name}/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_response(index_name).to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_elastic_info

    driver(CONFIG + %[parse_timestamp])
    driver.run(expect_emits: 1, timeout: 10)
    expected = {"message"    => "Hi from Fluentd!",
                "@timestamp" => "2019-11-14T16:45:10.559841000+09:00"}
    event = driver.events.map {|e| e.last}.last
    time = driver.events.map {|e| e[1]}.last
    expected_time = event_time("2019-11-14T16:45:10.559841000+09:00")
    assert_equal_event_time expected_time, time
    assert_equal expected, event
  end

  def test_emit_with_unparsable_timestamp
    stub_search_with_unparsable_timestamp
    stub_elastic_info

    driver(CONFIG + %[parse_timestamp true])
    driver.run(expect_emits: 1, timeout: 10)

    assert_equal ["not a time", "2019-11-14T16:45:10.559841000+09:00"],
                 driver.events.map {|e| e.last["@timestamp"]}
    assert_equal 1, driver.error_events.size
    tag, _time, record, error = driver.error_events.first
    assert_equal "opensearch_plugin.input.time.error", tag
    assert_equal "raw.opensearch", record["tag"]
    assert_equal "not a time", record["value"]
    assert_equal_event_time record["time"], driver.events.first[1]
    assert_kind_of ArgumentError, error
  end

  def test_emit_with_unparsable_timestamp_and_emit_error_label_event_false
    stub_search_with_unparsable_timestamp
    stub_elastic_info

    driver(CONFIG + %[parse_timestamp true
                      emit_error_label_event false
                      ])
    driver.run(expect_emits: 1, timeout: 10)

    assert_equal ["not a time", "2019-11-14T16:45:10.559841000+09:00"],
                 driver.events.map {|e| e.last["@timestamp"]}
    assert_empty driver.error_events
  end

  def test_emit_with_parse_timestamp_and_timstamp_format
    index_name = "fluentd"
    stub_request(@http_method, "http://localhost:9200/#{index_name}/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_response(index_name).to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_elastic_info

    driver(CONFIG + %[parse_timestamp true
                      timestamp_key_format %Y-%m-%dT%H:%M:%S.%N%z
                      ])
    driver.run(expect_emits: 1, timeout: 10)
    expected = {"message"    => "Hi from Fluentd!",
                "@timestamp" => "2019-11-14T16:45:10.559841000+09:00"}
    event = driver.events.map {|e| e.last}.last
    time = driver.events.map {|e| e[1]}.last
    expected_time = event_time("2019-11-14T16:45:10.559841000+09:00")
    assert_equal_event_time expected_time, time
    assert_equal expected, event
  end

  def test_emit_with_docinfo
    stub_request(@http_method, "http://localhost:9200/fluentd/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_response.to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_elastic_info

    driver(CONFIG + %[docinfo true])
    driver.run(expect_emits: 1, timeout: 10)
    expected = {"message"    => "Hi from Fluentd!",
                "@timestamp" => "2019-11-14T16:45:10.559841000+09:00"}
    expected.merge!({"@metadata"=>
                     {"_id"=>"MJ_faG4B16RqUMOji_nH",
                      "_index"=>"fluentd-2019.11.14",
                      "_type"=>"_doc"}
                    })
    event = driver.events.map {|e| e.last}.last
    assert_equal expected, event
  end

  def test_emit_with_slices
    stub_request(@http_method, "http://localhost:9200/fluentd/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"],\"slice\":{\"id\":0,\"max\":2}}").
      to_return(status: 200, body: sample_response.to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_request(@http_method, "http://localhost:9200/fluentd/_search?scroll=1m&size=1000").
      with(body: "{\"sort\":[\"_doc\"],\"slice\":{\"id\":1,\"max\":2}}").
      to_return(status: 200, body: sample_response.to_s,
                headers: {'Content-Type' => 'application/json'})
    stub_elastic_info

    driver(CONFIG + %[num_slices 2])
    driver.run(expect_emits: 1, timeout: 10)
    expected = [
      {"message"=>"Hi from Fluentd!", "@timestamp"=>"2019-11-14T16:45:10.559841000+09:00"},
      {"message"=>"Hi from Fluentd!", "@timestamp"=>"2019-11-14T16:45:10.559841000+09:00"},
    ]
    events = driver.events.map {|e| e.last}
    assert_equal expected, events
  end

  def test_emit_with_size
    stub_request(@http_method, "http://localhost:9200/fluentd/_search?scroll=1m&size=1").
      with(body: "{\"sort\":[\"_doc\"]}").
      to_return(status: 200, body: sample_scroll_response.to_s,
                headers: {'Content-Type' => 'application/json'})
    connection = 0
    scroll_request = stub_request(@http_method, "http://localhost:9200/_search/scroll?scroll=1m").
      with(
        body: "{\"scroll_id\":\"WomkoUKG0QPB679Ulo6TqQgh3pIGRUmrl9qXXGK3EeiQh9rbYNasTkspZQcJ01uz\"}") do
      connection += 1
    end
    stub_elastic_info
    scroll_request.to_return(lambda do |req|
                               if connection <= 1
                                 {status: 200, body: sample_scroll_response_2.to_s,
                                  headers: {'Content-Type' => 'application/json'}}
                               else
                                 {status: 200, body: sample_scroll_response_terminate.to_s,
                                  headers: {'Content-Type' => 'application/json'}}
                               end
                             end)
    stub_request(:delete, "http://localhost:9200/_search/scroll/WomkoUKG0QPB679Ulo6TqQgh3pIGRUmrl9qXXGK3EeiQh9rbYNasTkspZQcJ01uz").
      to_return(status: 200, body: "", headers: {})

    driver(CONFIG + %[size 1])
    driver.run(expect_emits: 1, timeout: 10)
    expected = [
      {"message"=>"Hi from Fluentd!", "@timestamp"=>"2019-11-14T16:45:10.559841000+09:00"},
      {"message"=>"Yaaaaaaay from Fluentd!", "@timestamp"=>"2019-11-14T15:49:41.112023000+09:00"}
    ]
    events = driver.events.map{|e| e.last}
    assert_equal expected, events
  end

end
