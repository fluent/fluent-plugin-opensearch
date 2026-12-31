require_relative '../helper'
require 'date'
require 'tmpdir'
require 'fluent/test/helpers'
require 'fluent/test/driver/output'
require 'fluent/version'
require 'flexmock/test_unit'
require 'fluent/plugin/out_opensearch_data_stream'

class OpenSearchOutputDataStreamTest < Test::Unit::TestCase
  include FlexMock::TestCase
  include Fluent::Test::Helpers

  attr_accessor :bulk_records, :index_cmds

  OPENSEARCH_DATA_STREAM_TYPE = "opensearch_data_stream"

  def setup
    Fluent::Test.setup
    @driver = nil
    log = Fluent::Engine.log
    log.out.logs.slice!(0, log.out.logs.length)
    @bulk_records = 0
  end

  def driver(conf='', os_version=1, client_version="\"1.0\"")
    # For request stub to detect compatibility.
    @os_version ||= os_version
    @client_version ||= client_version
    Fluent::Plugin::OpenSearchOutputDataStream.module_eval(<<-CODE)
      def detect_os_major_version
        #{@os_version}
      end
    CODE
    @driver ||= Fluent::Test::Driver::Output.new(Fluent::Plugin::OpenSearchOutputDataStream) {
      # v0.12's test driver assume format definition. This simulates ObjectBufferedOutput format
      if !defined?(Fluent::Plugin::Output)
        def format(tag, time, record)
          [time, record].to_msgpack
        end
      end
    }.configure(conf)
  end

  def sample_data_stream
    {
      'data_streams': [
                        {
                          'name' => 'foo',
                          'timestamp_field' => {
                            'name' => '@timestamp'
                          }
                        }
                      ]
    }
  end

  def sample_record
    {'@timestamp' => Time.now.iso8601, 'message' => 'Sample record'}
  end

  RESPONSE_ACKNOWLEDGED = {"acknowledged": true}
  DUPLICATED_DATA_STREAM_EXCEPTION = {"error": {}, "status": 400}
  NONEXISTENT_DATA_STREAM_EXCEPTION = {"error": {}, "status": 404}

  def stub_index_template(name="foo_tpl", url="http://localhost:9200")
    stub_request(:put, "#{url}/_index_template/#{name}").to_return(:status => [200, RESPONSE_ACKNOWLEDGED])
  end

  def stub_data_stream(name="foo", url="localhost:9200")
    stub_request(:put, "#{url}/_data_stream/#{name}").to_return(:status => [200, RESPONSE_ACKNOWLEDGED])
  end

  def stub_existent_data_stream?(name="foo", url="localhost:9200")
    stub_request(:get, "#{url}/_data_stream/#{name}").to_return(:status => [200, RESPONSE_ACKNOWLEDGED])
  end

  def stub_existent_template?(name="foo_tpl", url="localhost:9200")
    stub_request(:get, "#{url}/_index_template/#{name}").to_return(:status => [200, RESPONSE_ACKNOWLEDGED])
  end

  def stub_nonexistent_data_stream?(name="foo", url="localhost:9200")
    stub_request(:get, "#{url}/_data_stream/#{name}").to_return(:status => [404, OpenSearch::Transport::Transport::Errors::NotFound])
  end

  def stub_nonexistent_template?(name="foo_tpl", url="http://localhost:9200")
    stub_request(:get, "#{url}/_index_template/#{name}").to_return(:status => [404, OpenSearch::Transport::Transport::Errors::NotFound])
  end

  def stub_nonexistent_template_retry?(name="foo_tpl", url="http://localhost:9200")
    stub_request(:get, "#{url}/_index_template/#{name}").
      to_return({ status: 500, body: 'Internal Server Error' }, { status: 404, body: '{}' })
  end

  def stub_bulk_feed(datastream_name="foo", template_name="foo_tpl", url="http://localhost:9200")
    stub_request(:post, "#{url}/#{datastream_name}/_bulk").with do |req|
      # bulk data must be pair of OP and records
      # {"create": {}}\nhttp://localhost:9200/_data_stream/foo_bar
      # {"@timestamp": ...}
      @bulk_records += req.body.split("\n").size / 2
      @index_cmds = req.body.split("\n").map {|r| JSON.parse(r) }
    end
    stub_request(:post, "http://#{url}#{template_name}/_bulk").with do |req|
      # bulk data must be pair of OP and records
      # {"create": {}}\nhttp://localhost:9200/_data_stream/foo_bar
      # {"@timestamp": ...}
      @bulk_records += req.body.split("\n").size / 2
      @index_cmds = req.body.split("\n").map {|r| JSON.parse(r) }
    end
  end

  def stub_opensearch_info(url="http://localhost:9200/", version="1.2.2", headers={})
    body ="{\"version\":{\"number\":\"#{version}\", \"distribution\":\"opensearch\"},\"tagline\":\"The OpenSearch Project: https://opensearch.org/\"}"
    stub_request(:get, url).to_return({:status => 200, :body => body, :headers => { 'Content-Type' => 'json' }.merge(headers) })
  end

  def stub_default(datastream_name="foo", template_name="foo_tpl", host="http://localhost:9200")
    stub_opensearch_info(host)
    stub_nonexistent_template?(template_name)
    stub_index_template(template_name)
    stub_nonexistent_data_stream?(datastream_name)
    stub_data_stream(datastream_name)
  end

  def stub_opensearch_with_store_index_command_counts(url="http://localhost:9200/_bulk")
    if @index_command_counts == nil
      @index_command_counts = {}
      @index_command_counts.default = 0
    end

    stub_request(:post, url).with do |req|
      index_cmds = req.body.split("\n").map {|r| JSON.parse(r) }
      @index_command_counts[url] += index_cmds.size
    end
  end

  # ref. https://opensearch.org/docs/latest/opensearch/data-streams/
  class DataStreamNameTest < self

    def test_missing_data_stream_name
      conf = config_element(
        'ROOT', '', {
          '@type' => 'opensearch_datastream'
        })
      assert_raise Fluent::ConfigError.new("'data_stream_name' parameter is required") do
        driver(conf).run
      end
    end

    sub_test_case "invalid uppercase" do
      def test_stream_name
        conf = config_element(
          'ROOT', '', {
            '@type' => 'opensearch_datastream',
            'data_stream_name' => 'TEST',
            'data_stream_template_name' => 'template'
          })
        assert_raise Fluent::ConfigError.new("'data_stream_name' must be lowercase only: <TEST>") do
          driver(conf)
        end
      end
      def test_stream_template_name
        conf = config_element(
          'ROOT', '', {
            '@type' => 'opensearch_datastream',
            'data_stream_name' => 'default',
            'data_stream_template_name' => 'TEST-TPL'
          })
        assert_raise Fluent::ConfigError.new("'data_stream_template_name' must be lowercase only: <TEST-TPL>") do
          driver(conf)
        end
      end
    end

    sub_test_case "invalid parameters" do
      data("backslash" => "\\",
           "slash" => "/",
           "asterisk" => "*",
           "question" => "?",
           "doublequote" => "\"",
           "lt" => "<",
           "gt" => ">",
           "bar" => "|",
           "space" => " ",
           "comma" => ",",
           "sharp" => "#",
           "colon" => ":")
      def test_stream_name(data)
        c, _ = data
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "TEST#{c}",
            'data_stream_template_name' => "data_stream"
          })
        label = Fluent::Plugin::OpenSearchOutputDataStream::INVALID_CHARACTERS.join(',')
        assert_raise Fluent::ConfigError.new("'data_stream_name' must not contain invalid characters #{label}: <TEST#{c}>") do
          driver(conf)
        end
      end

      data("backslash" => "\\",
           "slash" => "/",
           "asterisk" => "*",
           "question" => "?",
           "doublequote" => "\"",
           "lt" => "<",
           "gt" => ">",
           "bar" => "|",
           "space" => " ",
           "comma" => ",",
           "sharp" => "#",
           "colon" => ":")
      def test_stream_template_name(data)
        c, _ = data
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "default",
            'data_stream_template_name' => "TEST#{c}"
          })
        label = Fluent::Plugin::OpenSearchOutputDataStream::INVALID_CHARACTERS.join(',')
        assert_raise Fluent::ConfigError.new("'data_stream_template_name' must not contain invalid characters #{label}: <TEST#{c}>") do
          driver(conf)
        end
      end
    end

    sub_test_case "invalid start characters" do
      data("hyphen" => "-",
           "underscore" => "_",
           "plus" => "+",
           "period" => ".")
      def test_stream_name(data)
        c, _ = data
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "#{c}TEST",
            'data_stream_template_name' => "template"
          })
        label = Fluent::Plugin::OpenSearchOutputDataStream::INVALID_START_CHRACTERS.join(',')
        assert_raise Fluent::ConfigError.new("'data_stream_name' must not start with #{label}: <#{c}TEST>") do
          driver(conf)
        end
      end

      data("hyphen" => "-",
           "underscore" => "_",
           "plus" => "+",
           "period" => ".")
      def test_stream_template_name(data)
        c, _ = data
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "default",
            'data_stream_template_name' => "#{c}TEST"
          })
        label = Fluent::Plugin::OpenSearchOutputDataStream::INVALID_START_CHRACTERS.join(',')
        assert_raise Fluent::ConfigError.new("'data_stream_template_name' must not start with #{label}: <#{c}TEST>") do
          driver(conf)
        end
      end
    end

    sub_test_case "invalid dots" do
      data("current" => ".",
           "parents" => "..")
      def test_stream_name
        c, _ = data
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "#{c}",
            'data_stream_template_name' => "template"
          })
        assert_raise Fluent::ConfigError.new("'data_stream_name' must not be . or ..: <#{c}>") do
          driver(conf)
        end
      end

      data("current" => ".",
           "parents" => "..")
      def test_stream_template_name
        c, _ = data
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "default",
            'data_stream_template_name' => "#{c}"
          })
        assert_raise Fluent::ConfigError.new("'data_stream_template_name' must not be . or ..: <#{c}>") do
          driver(conf)
        end
      end
    end

    sub_test_case "invalid length" do
      def test_stream_name
        c = "a" * 256
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "#{c}",
            'data_stream_template_name' => "template"
          })
        assert_raise Fluent::ConfigError.new("'data_stream_name' must not be longer than 255 bytes: <#{c}>") do
          driver(conf)
        end
      end

      def test_stream_template_name
        c = "a" * 256
        conf = config_element(
          'ROOT', '', {
            '@type' => OPENSEARCH_DATA_STREAM_TYPE,
            'data_stream_name' => "default",
           'data_stream_template_name' => "#{c}"
          })
        assert_raise Fluent::ConfigError.new("'data_stream_template_name' must not be longer than 255 bytes: <#{c}>") do
          driver(conf)
        end
      end
    end
  end

  def test_datastream_configure
    stub_default
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => "foo_tpl"
      })
    assert_equal "foo", driver(conf).instance.data_stream_name
  end

  def test_hosts_list_configure
    config = %{
      hosts            https://john:password@host1:443/elastic/,http://host2
      path             /default_path
      user             default_user
      password         default_password
      data_stream_name default
    }
    stub_opensearch_info("https://host1:443/elastic/", "1.2.2",
                         {'Authorization'=>"Basic #{Base64.encode64('john:password').split.first}"})
    stub_opensearch_info("http://host2/default_path/_data_stream/default", "1.2.2",
                         {'Authorization'=>"Basic #{Base64.encode64('john:password').split.first}"})
    stub_existent_data_stream?("default", "https://host1/elastic")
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
  end

  def test_datastream_configure_retry
    stub_opensearch_info
    stub_nonexistent_template_retry?
    stub_index_template
    stub_nonexistent_data_stream?
    stub_data_stream
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => "foo_tpl"
    })
    assert_equal "foo", driver(conf).instance.data_stream_name
  end

  def test_template_file
    stub_default
    cwd = File.dirname(__FILE__)
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => "foo_tpl",
      'template_file' => File.join(cwd, 'datastream_template.json')
    })
    assert_equal "foo", driver(conf).instance.data_stream_name
  end

  def test_existent_data_stream
    stub_index_template
    stub_existent_data_stream?
    stub_data_stream
    stub_opensearch_info
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => "foo_tpl"
      })
    assert_equal "foo", driver(conf).instance.data_stream_name
  end

  def test_template_unset
    stub_index_template
    stub_existent_data_stream?
    stub_data_stream
    stub_opensearch_info
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
      })
    assert_equal "foo", driver(conf).instance.data_stream_name
    assert_equal "foo_template", driver(conf).instance.data_stream_template_name
  end

  def test_placeholder
    dsname = "foo_test"
    tplname = "foo_tpl_test"
    stub_default(dsname, tplname)
    stub_bulk_feed(dsname, tplname)
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo_${tag}',
        'data_stream_template_name' => "foo_tpl_${tag}"
      })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_equal 1, @bulk_records
  end

  def test_placeholder_with_capital_letters
    dsname = "foo_test.capital_letters"
    tplname = "foo_tpl_test.capital_letters"
    stub_default(dsname, tplname)
    stub_bulk_feed(dsname, tplname)
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo_${tag}',
        'data_stream_template_name' => "foo_tpl_${tag}"
      })
    driver(conf).run(default_tag: 'TEST.CAPITAL_LETTERS') do
      driver.feed(sample_record)
    end
    assert_equal 1, @bulk_records
  end

  def test_placeholder_params_unset
    dsname = "foo_test"
    tplname = "foo_test_template"
    stub_default(dsname, tplname)
    stub_bulk_feed(dsname, tplname)
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo_${tag}',
      })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_equal 1, @bulk_records
  end


  def test_time_placeholder
    time = Time.now
    dsname = "foo_#{time.strftime("%Y%m%d")}"
    tplname = "foo_tpl_#{time.strftime("%Y%m%d")}"
    stub_default(dsname, tplname)
    stub_bulk_feed(dsname, tplname)
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo_%Y%m%d',
        'data_stream_template_name' => 'foo_tpl_%Y%m%d'
      }, [config_element('buffer', 'time', {
                          'timekey' => '1d'
                        }, [])]
      )
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_equal 1, @bulk_records
  end

  def test_custom_record_placeholder
    keys = ["bar", "baz"]
    keys.each do |key|
      dsname = "foo_#{key}"
      tplname = "foo_tpl_#{key}"
      stub_default(dsname, tplname)
      stub_bulk_feed(dsname, tplname)
    end
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo_${key1}',
        'data_stream_template_name' => 'foo_tpl_${key1}'
      }, [config_element('buffer', 'tag,key1', {
                          'timekey' => '1d'
                        }, [])]
    )
    driver(conf).run(default_tag: 'test') do
      keys.each do |key|
        record = sample_record.merge({"key1" => key})
        driver.feed(record)
      end
    end
    assert_equal keys.count, @bulk_records
  end

  def test_bulk_insert_feed
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => 'foo_tpl'
    })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_equal 1, @bulk_records
  end

  data("path in hosts" => ["hosts http://localhost:9200/os/", "/os"],
       "path parameter" => ["path /os/", "/os"],
       "root path" => ["path /", ""])
  def test_bulk_with_trailing_slash((host_config, path))
    url = "http://localhost:9200#{path}"
    # Let configuration finish with either path so the test exercises the bulk request.
    stub_opensearch_info("#{url}/")
    stub_opensearch_info("#{url}//")
    stub_existent_data_stream?("foo", url)
    stub_existent_data_stream?("foo", "#{url}/")
    bulk = stub_request(:post, "#{url}/foo/_bulk").
      to_return(status: 200, body: '{"errors":false}', headers: {'Content-Type' => 'application/json'})

    d = driver(%[
      data_stream_name foo
      #{host_config}
    ])
    client = d.instance.client
    assert_same(client, d.instance.client)
    d.run(default_tag: 'test') do
      d.feed(sample_record)
    end

    assert_requested(bulk)
  end

  def test_placeholder_writes_to_multi_hosts
    stub_default("foo_bar", "foo_tpl_bar")
    hosts = [['192.168.33.50', 9201], ['192.168.33.51', 9201], ['192.168.33.52', 9201]]
    hosts_string = hosts.map {|x| "#{x[0]}:#{x[1]}"}.compact.join(',')
    hosts.each do |host_info|
      host, port = host_info
      stub_opensearch_with_store_index_command_counts("http://#{host}:#{port}/foo_bar/_bulk")
      stub_opensearch_info("http://#{host}:#{port}/")
      stub_request(:get, "http://#{host}:#{port}/_data_stream/foo_bar").
        to_return(status: 200, body: "", headers: {})
    end

    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo_${key1}',
      'data_stream_template_name' => 'foo_tpl_${key1}',
      'hosts' => "#{hosts_string}"
    }, [config_element('buffer', 'tag,key1', {
      'timekey' => '1d'
    }, [])])
    driver(conf).run(default_tag: 'test') do
      hashes = {
        'age' => rand(100),
        'key1' => 'bar'
      }
      1000.times do
        driver.feed(sample_record.merge(hashes))
      end
    end

    # @note: we cannot make multi chunks with options (flush_interval, buffer_chunk_limit)
    # it's Fluentd test driver's constraint
    # so @index_command_counts.size is always 1
    assert(@index_command_counts.size > 0, "not working with hosts options")

    total = 0
    @index_command_counts.each do |_, count|
      total += count
    end
    assert_equal(2000, total)
  end

  def test_template_retry_install_fails
    cwd = File.dirname(__FILE__)
    template_file = File.join(cwd, 'test_index_template.json')

    config = %{
      host                       logs.google.com
      port                       778
      scheme                     https
      data_stream_name           foo
      data_stream_template_name  foo_tpl
      user                       john
      password                   doe
      template_name              logstash
      template_file              #{template_file}
      max_retry_putting_template 3
    }

    connection_resets = 0
    # check if template exists
    stub_request(:get, "https://logs.google.com:778/_index_template/logstash")
      .with(basic_auth: ['john', 'doe']) do |req|
      connection_resets += 1
      raise Faraday::ConnectionFailed, "Test message"
    end
    stub_opensearch_info("https://logs.google.com:778/")

    assert_raise(Fluent::Plugin::OpenSearchError::RetryableOperationExhaustedFailure) do
      driver(config)
    end

    assert_equal(4, connection_resets)
  end

  def test_uses_custom_time_key
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'time_key' => 'vtm'
    })

    ts = DateTime.new(2021,2,3).iso8601(9)
    record = {
      'vtm' => ts,
      'message' => 'Sample Record'
    }

    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(index_cmds[1].has_key? '@timestamp')
    assert_equal(ts, index_cmds[1]['@timestamp'])
  end

  def test_uses_custom_time_key_with_format
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'time_key' => 'vtm',
      'time_key_format' => '%Y-%m-%d %H:%M:%S.%N%z'
    })
    ts = "2021-02-03 13:14:01.673+02:00"
    record = {
      'vtm' => ts,
      'message' => 'Sample Record'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(index_cmds[1].has_key? '@timestamp')
    assert_equal(DateTime.parse(ts).iso8601(9), index_cmds[1]['@timestamp'])
  end

  def test_record_no_timestamp
    stub_default
    stub_bulk_feed
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl'
    })
    record = {
      'message' => 'Sample Record'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(index_cmds[1].has_key? '@timestamp')
  end

  def test_record_with_include_tag_key
    stub_default
    stub_bulk_feed
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'include_tag_key' => true,
      'tag_key' => 'test_tag'
    })
    record = {
      'message' => 'Sample Record'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(index_cmds[1].has_key?('test_tag'))
  end

  def test_record_without_include_tag_key
    stub_default
    stub_bulk_feed
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'include_tag_key' => false
    })
    record = {
      'message' => 'Sample Record'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(!index_cmds[1].has_key?('test'))
  end

  def test_record_with_remove_keys
    stub_default
    stub_bulk_feed
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'remove_keys' => 'remove_me'
    })
    record = {
      'message' => 'Sample Record',
      'remove_me' => 'foo'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(!index_cmds[1].has_key?('remove_me'))
  end

  data("JSON array" => '["remove_me", "remove_me_too"]',
       "list"       => ["remove_me", "remove_me_too"])
  def test_record_with_remove_keys_given_as_an_array(remove_keys)
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'remove_keys' => remove_keys
    })
    record = {
      'message' => 'Sample Record',
      'remove_me' => 'foo',
      'remove_me_too' => 'bar'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert(!index_cmds[1].has_key?('remove_me'))
    assert(!index_cmds[1].has_key?('remove_me_too'))
    assert(index_cmds[1].has_key?('message'))
  end

  data("fixed"       => ["mypipeline", "mypipeline"],
       "placeholder" => ["pipeline-${tag}", "pipeline-test"])
  def test_record_with_pipeline(data)
    pipeline, expected = data
    stub_default
    bulk = stub_request(:post, "http://localhost:9200/foo/_bulk").with(query: {"pipeline" => expected})
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'pipeline' => pipeline
    })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_requested(bulk)
  end

  def test_record_with_empty_pipeline
    stub_default
    bulk = stub_request(:post, "http://localhost:9200/foo/_bulk")
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'pipeline' => ''
    })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_requested(bulk)
  end

  def test_record_with_pipeline_placeholder_expanded_to_empty
    stub_default
    bulk = stub_request(:post, "http://localhost:9200/foo/_bulk")
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'pipeline' => '${pipeline_id}'
    }, [config_element('buffer', 'tag,pipeline_id', {})])
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    assert_requested(bulk)
  end

  def pipeline_with_bad_tag_conf
    config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'pipeline' => 'pipe-${tag}',
      'id_key' => 'req_id'
    }, [config_element('buffer', 'tag', {'disable_chunk_backup' => 'true'})])
  end

  def test_invalid_records_go_to_error_when_pipeline_cannot_be_built
    stub_default
    bulk = stub_request(:post, %r{http://localhost:9200/foo/_bulk})
    driver(pipeline_with_bad_tag_conf).run(default_tag: '/badtag') do
      driver.feed({'message' => 'bad', 'req_id' => [1]})
    end
    assert_equal 1, driver.error_events.size
    assert_not_requested(bulk)
  end

  def test_chunk_with_valid_records_is_not_sent_to_error_when_pipeline_cannot_be_built
    # The tag "/badtag" fails to expand only with the path check of Fluentd 1.19.3 or later.
    omit("Fluentd #{Fluent::VERSION} expands a tag with a slash") if Gem::Version.new(Fluent::VERSION) < Gem::Version.new("1.19.3")
    stub_default
    bulk = stub_request(:post, %r{http://localhost:9200/foo/_bulk})
    driver(pipeline_with_bad_tag_conf).run(default_tag: '/badtag') do
      driver.feed({'message' => 'bad', 'req_id' => [1]})
      driver.feed({'message' => 'good', 'req_id' => 'ok'})
    end
    assert_equal [], driver.error_events
    assert_not_requested(bulk)
  end

  def test_record_with_id_key
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'id_key' => 'request_id'
    })
    record = {
      'message' => 'Sample Record',
      'request_id' => '42'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert_equal({'_id' => '42'}, index_cmds[0]['create'])
    assert_equal('42', index_cmds[1]['request_id'])
  end

  def test_record_with_nested_id_key_and_remove_keys
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'id_key' => 'nested.request_id',
      'remove_keys' => 'nested'
    })
    record = {
      'message' => 'Sample Record',
      'nested' => {'request_id' => '42'}
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert_equal({'_id' => '42'}, index_cmds[0]['create'])
    assert(!index_cmds[1].has_key?('nested'))
  end

  def test_record_without_id_key_value
    stub_default
    stub_bulk_feed
    conf = config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'id_key' => 'request_id'
    })
    record = {
      'message' => 'Sample Record'
    }
    driver(conf).run(default_tag: 'test') do
      driver.feed(record)
    end
    assert_equal({}, index_cmds[0]['create'])
  end

  def id_key_conf(id_key)
    config_element(
      'ROOT', '', {
      '@type' => OPENSEARCH_DATA_STREAM_TYPE,
      'data_stream_name' => 'foo',
      'data_stream_template_name' => 'foo_tpl',
      'id_key' => id_key
    })
  end

  # Before fluent/fluentd#5657, Fluentd raises an error for this key, and the record goes to @ERROR.
  # After it, the key is treated as missing, and the record is sent without `_id`.
  def test_unreadable_nested_id_key_does_not_block_valid_records
    stub_default
    stub_bulk_feed
    driver(id_key_conf('nested.request_id')).run(default_tag: 'test') do
      driver.feed({'message' => 'good', 'nested' => {'request_id' => '42'}})
      driver.feed({'message' => 'bad', 'nested' => 'plain-string'})
    end
    sent = index_cmds.each_slice(2).map { |action, body| [body['message'], action['create']] }
    failed = driver.error_events.map { |_tag, _time, record| record['message'] }
    assert_equal ['good', {'_id' => '42'}], sent.shift
    assert_include [[[], ['bad']], [[['bad', {}]], []]], [sent, failed]
  end

  def test_record_that_cannot_be_dumped_leaves_no_action_line
    stub_default
    stub_bulk_feed
    driver(id_key_conf('request_id'))
    # Without the oj gem, JSON.generate raises on a string that is not valid UTF-8.
    driver.instance.instance_variable_set(:@dump_proc, JSON.method(:generate))
    driver.run(default_tag: 'test') do
      driver.feed({'message' => 'a', 'request_id' => '1'})
      driver.feed({'message' => "\xff".dup.force_encoding('UTF-8'), 'request_id' => '2'})
      driver.feed({'message' => 'c', 'request_id' => '3'})
    end
    assert_equal 2, @bulk_records
    assert_equal ['1', '3'], index_cmds.each_slice(2).map { |action, _body| action['create']['_id'] }
    assert_equal ['2'], driver.error_events.map { |e| e[2]['request_id'] }
  end

  def test_invalid_id_values_do_not_block_valid_records
    stub_default
    stub_bulk_feed
    driver(id_key_conf('request_id')).run(default_tag: 'test') do
      driver.feed({'message' => 'valid', 'request_id' => '1'})
      driver.feed({'message' => 'hash', 'request_id' => {'a' => 1}})
      driver.feed({'message' => 'array', 'request_id' => [1]})
      driver.feed({'message' => 'too long', 'request_id' => 'a' * 513})
      driver.feed({'message' => 'longest', 'request_id' => "\u00e9" * 256})
      driver.feed({'message' => 'empty', 'request_id' => ''})
    end
    assert_equal 3, @bulk_records
    assert_equal({'_id' => '1'}, index_cmds[0]['create'])
    assert_equal({'_id' => "\u00e9" * 256}, index_cmds[2]['create'])
    assert_equal({}, index_cmds[4]['create'])
    assert_equal 'empty', index_cmds[5]['message']
    assert_equal ['hash', 'array', 'too long'], driver.error_events.map { |e| e[2]['message'] }
    assert(driver.error_events.all? { |e| e[3].message.include?("'request_id'") })
  end

  def test_duplicate_id_conflict_is_not_reported_as_failure
    stub_default
    stub_request(:post, "http://localhost:9200/foo/_bulk").to_return(
      status: 200,
      body: {
        'errors' => true,
        'items' => [
          { 'create' => { 'status' => 201, '_index' => 'foo' } },
          { 'create' => { 'status' => 409, '_index' => 'foo',
                          'error' => { 'type' => 'version_conflict_engine_exception' } } }
        ]
      }.to_json,
      headers: { 'Content-Type' => 'application/json' }
    )
    driver(id_key_conf('request_id')).run(default_tag: 'test') do
      driver.feed({'message' => 'new', 'request_id' => '1'})
      driver.feed({'message' => 'retried', 'request_id' => '2'})
    end
    assert_nil driver.logs.find { |l| l.include?("Could not bulk insert") }
    assert_equal [], driver.error_events
  end

  def test_bulk_error_logs_only_failed_items
    stub_default
    stub_request(:post, "http://localhost:9200/foo/_bulk").to_return(
      status: 200,
      body: {
        'errors' => true,
        'items' => [
          { 'create' => { 'status' => 201, '_index' => 'foo' } },
          { 'create' => { 'status' => 201, '_index' => 'foo' } },
          { 'create' => { 'status' => 400, '_index' => 'foo',
                          'error' => { 'type' => 'mapper_parsing_exception', 'reason' => 'failed to parse' } } }
        ]
      }.to_json,
      headers: { 'Content-Type' => 'application/json' }
    )
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => 'foo_tpl'
      })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    error_log = driver.logs.find { |l| l.include?("Could not bulk insert") }
    assert_not_nil error_log, "Expected an error log entry for bulk insert failure"
    assert_match(/1 item\(s\) failed/, error_log)
    assert_no_match(/201/, error_log)
  end

  def test_bulk_error_logs_5xx_items
    stub_default
    stub_request(:post, "http://localhost:9200/foo/_bulk").to_return(
      status: 200,
      body: {
        'errors' => true,
        'items' => [
          { 'create' => { 'status' => 200, '_index' => 'foo' } },
          { 'create' => { 'status' => 500, '_index' => 'foo',
                          'error' => { 'type' => 'internal_server_error' } } }
        ]
      }.to_json,
      headers: { 'Content-Type' => 'application/json' }
    )
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => 'foo_tpl'
      })
    driver(conf).run(default_tag: 'test') do
      driver.feed(sample_record)
    end
    error_log = driver.logs.find { |l| l.include?("Could not bulk insert") }
    assert_not_nil error_log, "Expected an error log entry for bulk insert failure"
    assert_match(/1 item\(s\) failed/, error_log)
    assert_no_match(/200/, error_log)
  end

  def test_bulk_error_emits_failed_records_to_error_label
    stub_default
    stub_request(:post, "http://localhost:9200/foo/_bulk").to_return(
      status: 200,
      body: {
        'errors' => true,
        'items' => [
          { 'create' => { 'status' => 201, '_index' => 'foo' } },
          { 'create' => { 'status' => 400, '_index' => 'foo',
                          'error' => { 'type' => 'mapper_parsing_exception', 'reason' => 'failed to parse' } } }
        ]
      }.to_json,
      headers: { 'Content-Type' => 'application/json' }
    )
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => 'foo_tpl',
        'emit_error_label_event' => 'true'
      })
    error_events = []
    flexmock(Fluent::Engine).should_receive(:emit_error_event).and_return { |tag, time, record, e|
      error_events << { tag: tag, record: record, error: e }
    }
    d = driver(conf)
    flexmock(d.instance.router).should_receive(:emit_error_event).and_return { |tag, time, record, e|
      error_events << { tag: tag, record: record, error: e }
    }
    d.run(default_tag: 'test') do
      d.feed(event_time, sample_record)
      d.feed(event_time, sample_record)
    end
    assert_equal 1, error_events.size, "Expected exactly one record routed to @ERROR"
    assert_match(/400/, error_events.first[:error].message)
  end

  def test_bulk_error_does_not_emit_error_events_when_disabled
    stub_default
    stub_request(:post, "http://localhost:9200/foo/_bulk").to_return(
      status: 200,
      body: {
        'errors' => true,
        'items' => [
          { 'create' => { 'status' => 400, '_index' => 'foo',
                          'error' => { 'type' => 'mapper_parsing_exception', 'reason' => 'failed to parse' } } }
        ]
      }.to_json,
      headers: { 'Content-Type' => 'application/json' }
    )
    conf = config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => 'foo_tpl',
        'emit_error_label_event' => 'false'
      })
    error_events = []
    d = driver(conf)
    flexmock(d.instance.router).should_receive(:emit_error_event).never
    d.run(default_tag: 'test') do
      d.feed(event_time, sample_record)
    end
    error_log = d.logs.find { |l| l.include?("Could not bulk insert") }
    assert_not_nil error_log, "Expected summary error log even when emit_error_label_event is false"
  end

  CREATED_ITEM = { 'status' => 201 }
  UNAVAILABLE_ITEM = { 'status' => 503, 'error' => { 'type' => 'unavailable_shards_exception' } }

  def bulk_response(*items)
    {
      status: 200,
      body: { 'errors' => items.any? { |item| item['error'] }, 'items' => items.map { |item| { 'create' => item } } }.to_json,
      headers: { 'Content-Type' => 'application/json' }
    }
  end

  # Feeds records and answers each bulk request with the next response. The last response
  # repeats. Returns the messages in each bulk request, and the messages that go to @ERROR.
  def run_with_bulk_responses(record_count, *responses, options: {}, elements: [], wait: true, tag: 'test')
    stub_default
    requests = []
    stub_request(:post, "http://localhost:9200/foo/_bulk").with { |req|
      requests << req.body.lines.each_slice(2).map { |_action, body| JSON.parse(body)['message'] }
    }.to_return(*responses)
    d = driver(config_element(
      'ROOT', '', {
        '@type' => OPENSEARCH_DATA_STREAM_TYPE,
        'data_stream_name' => 'foo',
        'data_stream_template_name' => 'foo_tpl'
      }.merge(options), elements))
    flexmock(d.instance).should_receive(:wait_for_item_retry).and_return(true) unless wait
    flexmock(d.instance.router).should_receive(:emit_stream).never
    errors = []
    flexmock(d.instance.router).should_receive(:emit_error_event).and_return { |_tag, _time, record, e|
      errors << [record['message'], e.message[/status \d+/]]
    }
    stopping = yield d.instance, requests if block_given?
    d.run(default_tag: tag, shutdown: false) do
      record_count.times { |i| d.feed(event_time, { 'message' => i }) }
    end
    # The buffer must not be closed while a test still runs before_shutdown.
    stopping.join if Thread === stopping # flexmock objects can answer true to is_a?
    [requests, errors]
  ensure
    d&.instance_shutdown
  end

  def test_bulk_error_retries_only_temporarily_failed_items
    requests, errors = run_with_bulk_responses(
      5,
      bulk_response(
        CREATED_ITEM,
        UNAVAILABLE_ITEM,
        { 'status' => 400, 'error' => { 'type' => 'mapper_parsing_exception' } },
        { 'status' => 429, 'error' => { 'type' => 'rejected_execution_exception' } },
        { 'status' => 500, 'error' => { 'type' => 'fail_processor_exception' } }
      ),
      bulk_response(CREATED_ITEM)
    )
    assert_equal [[0, 1, 2, 3, 4], [1]], requests
    assert_equal [[2, 'status 400'], [3, 'status 429'], [4, 'status 500']], errors
    assert_equal 1, driver.logs.count { |l| l.include?('[warn]') && l.include?('Retrying 1 item(s) in Data Stream: foo') }
    assert(driver.logs.any? { |l| l.include?('status 503: unavailable_shards_exception') })
  end

  def test_bulk_error_sends_item_to_error_label_once_after_the_last_retry
    requests, errors = run_with_bulk_responses(2, bulk_response(CREATED_ITEM, UNAVAILABLE_ITEM), bulk_response(UNAVAILABLE_ITEM), wait: false)
    assert_equal [[0, 1], [1], [1], [1]], requests
    assert_equal [[1, 'status 503']], errors
  end

  def test_bulk_error_drops_item_after_the_last_retry_without_error_label_events
    requests, errors = run_with_bulk_responses(1, bulk_response(UNAVAILABLE_ITEM), options: { 'emit_error_label_event' => 'false' }, wait: false)
    assert_equal [[0]] * 4, requests
    assert_equal [], errors
    assert(driver.logs.any? { |l| l.include?('Could not bulk insert to Data Stream: foo, 1 item(s) failed.') })
  end

  def test_bulk_error_handles_a_new_status_of_a_retried_item
    requests, errors = run_with_bulk_responses(
      3,
      bulk_response(UNAVAILABLE_ITEM, UNAVAILABLE_ITEM, UNAVAILABLE_ITEM),
      bulk_response({ 'status' => 409, 'error' => { 'type' => 'version_conflict_engine_exception' } },
                    { 'status' => 400, 'error' => { 'type' => 'mapper_parsing_exception' } },
                    UNAVAILABLE_ITEM),
      bulk_response(CREATED_ITEM),
      wait: false
    )
    assert_equal [[0, 1, 2], [0, 1, 2], [2]], requests
    assert_equal [[1, 'status 400']], errors
  end

  def test_bulk_error_does_not_send_the_chunk_again_when_a_retry_request_fails
    requests, errors = run_with_bulk_responses(
      2, bulk_response(CREATED_ITEM, UNAVAILABLE_ITEM), { status: 503, body: 'unavailable' }, bulk_response(CREATED_ITEM), wait: false
    )
    assert_equal [[0, 1], [1], [1]], requests
    assert_equal [], errors
  end

  def test_bulk_error_sends_item_to_error_label_when_every_retry_request_fails
    requests, errors = run_with_bulk_responses(2, bulk_response(CREATED_ITEM, UNAVAILABLE_ITEM), { status: 503, body: 'unavailable' }, wait: false)
    assert_equal [[0, 1], [1], [1], [1]], requests
    assert_equal [[1, 'status 503']], errors
  end

  def test_bulk_error_sends_item_to_error_label_when_the_retry_responses_have_no_items
    requests, errors = run_with_bulk_responses(
      2,
      bulk_response(CREATED_ITEM, UNAVAILABLE_ITEM),
      { status: 200, body: '{}', headers: { 'Content-Type' => 'application/json' } },
      wait: false
    )
    assert_equal [[0, 1], [1], [1], [1]], requests
    assert_equal [[1, 'status 503']], errors
  end

  def test_bulk_error_sends_item_to_error_label_when_the_retried_items_have_no_status
    no_status = { 'error' => { 'type' => 'unavailable_shards_exception' } }
    requests, errors = run_with_bulk_responses(
      2, bulk_response(CREATED_ITEM, UNAVAILABLE_ITEM), bulk_response(no_status), wait: false
    )
    assert_equal [[0, 1], [1], [1], [1]], requests
    assert_equal [[1, 'status 503']], errors
  end

  def test_bulk_error_does_not_retry_unrecoverable_types
    requests, errors = run_with_bulk_responses(
      1, bulk_response(UNAVAILABLE_ITEM), options: { 'unrecoverable_record_types' => '["unavailable_shards_exception"]' }
    )
    assert_equal [[0]], requests
    assert_equal [[0, 'status 503']], errors
  end

  def test_bulk_error_does_not_retry_when_fluentd_is_stopping
    requests, errors = run_with_bulk_responses(1, bulk_response(UNAVAILABLE_ITEM)) do |plugin, _requests|
      flexmock(plugin).should_receive(:stopped?).and_return(true)
    end
    assert_equal [[0]], requests
    assert_equal [[0, 'status 503']], errors
  end

  def test_bulk_error_stops_waiting_when_fluentd_stops
    started = Fluent::Clock.now
    requests, errors = run_with_bulk_responses(1, bulk_response(UNAVAILABLE_ITEM)) do |plugin, _requests|
      # Fluentd stops after the first request, during the first wait.
      plugin.define_singleton_method(:wait_for_item_retry) do |_seconds|
        define_singleton_method(:stopped?) { true }
        super(60)
      end
    end
    assert_equal [[0]], requests
    assert_equal [[0, 'status 503']], errors
    assert_operator(Fluent::Clock.now - started, :<, 30)
  end

  data('a memory buffer' => 'memory', 'a file buffer' => 'file')
  def test_bulk_error_before_shutdown_waits_for_the_retry(buffer_type)
    dir = Dir.mktmpdir
    buffer = config_element('buffer', '', { '@type' => buffer_type, 'path' => dir })
    entered = Queue.new
    release = Queue.new
    plugin = nil
    stopping = nil
    _, errors = run_with_bulk_responses(1, bulk_response(UNAVAILABLE_ITEM), elements: [buffer]) do |instance, _requests|
      plugin = instance
      flexmock(plugin).should_receive(:wait_for_item_retry).and_return { entered << true; release.pop; false }
      stopping = Thread.new do
        entered.pop
        waiting = Thread.new { plugin.before_shutdown }
        waited = waiting.join(0.5).nil?
        release << true
        waiting.join
        waited
      end
    end
    assert_true stopping.value, 'before_shutdown must wait for the retry'
    assert_equal [[0, 'status 503']], errors
  ensure
    FileUtils.remove_entry(dir)
  end

  # The router is set to nil in after_shutdown, so before_shutdown must wait until every failed record is emitted.
  data('a template request' => :template, 'a bulk request' => :request, 'the error events' => :emit)
  def test_before_shutdown_waits_for(blocked_at)
    entered = Queue.new
    release = Queue.new
    block = -> { entered << true; release.pop }
    rejected = bulk_response(*[{ 'status' => 400, 'error' => { 'type' => 'mapper_parsing_exception' } }] * 2)
    response = ->(_req) { block.call if blocked_at == :request; rejected }
    stopping = nil
    errors = []
    run_with_bulk_responses(2, response, options: { 'data_stream_name' => 'fo${tag}' }, tag: 'o') do |plugin, _requests|
      plugin.define_singleton_method(:create_index_template) { |*_args| block.call if blocked_at == :template }
      router = flexmock('router')
      router.should_receive(:emit_error_event).and_return do |_tag, _time, record, _e|
        block.call if blocked_at == :emit && errors.empty?
        errors << record['message']
      end
      plugin.define_singleton_method(:router) { router }
      stopping = Thread.new do
        entered.pop
        before_shutdown = Thread.new { plugin.before_shutdown; errors.dup }
        waited = before_shutdown.join(0.5).nil?
        release << true
        [waited, before_shutdown.value]
      end
    end
    waited, emitted = stopping.value
    assert_true waited, 'before_shutdown must wait for the write'
    assert_equal [0, 1], emitted
  end

  def test_before_shutdown_does_not_wait_for_a_template_retry
    entered = Queue.new
    release = Queue.new
    stopping = nil
    run_with_bulk_responses(1, bulk_response(CREATED_ITEM), options: { 'data_stream_name' => 'fo${tag}' }, tag: 'o') do |plugin, _requests|
      retrying = nil
      plugin.define_singleton_method(:create_index_template) do |*_args|
        retry_operate(1) do
          if retrying.nil?
            retrying = Thread.current
            raise Timeout::Error
          end
        end
      end
      plugin.define_singleton_method(:sleep) do |seconds|
        next super(seconds) unless Thread.current == retrying
        entered << true
        release.pop
      end
      stopping = Thread.new do
        entered.pop
        ended = !Thread.new { plugin.before_shutdown }.join(10).nil?
        release << true
        ended
      end
    end
    assert_true stopping.value, 'before_shutdown must end while the template is retried'
  end

  def test_bulk_error_stop_does_not_wait_forever_for_a_blocked_error_event
    blocked = Queue.new
    release = Queue.new
    stopping = nil
    run_with_bulk_responses(1, bulk_response(UNAVAILABLE_ITEM), wait: false) do |plugin, _requests|
      # Like an output in @ERROR with a full buffer and `overflow_action block`.
      router = flexmock('router')
      router.should_receive(:emit_error_event).and_return { blocked << true; release.pop }
      plugin.define_singleton_method(:router) { router }
      stopping = Thread.new do
        blocked.pop
        stop_ended = !Thread.new { plugin.stop }.join(10).nil?
        before_shutdown = Thread.new { plugin.before_shutdown }
        waited = before_shutdown.join(0.5).nil?
        release << true
        before_shutdown.join
        [stop_ended, waited, plugin.stopped? && plugin.before_shutdown?]
      end
    end
    stop_ended, waited, called_super = stopping.value
    assert_true stop_ended, 'stop must return while the emit is blocked'
    assert_true waited, 'before_shutdown must wait until the emit ends'
    assert_true called_super
  end

end
