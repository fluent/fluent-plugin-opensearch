
require_relative 'out_opensearch'

module Fluent::Plugin
  class OpenSearchOutputDataStream < OpenSearchOutput

    Fluent::Plugin.register_output('opensearch_data_stream', self)

    helpers :event_emitter

    config_param :data_stream_name, :string
    config_param :data_stream_template_name, :string, :default => nil
    # OpenSearch 1.0 or later always support new style of index template.
    config_set_default :use_legacy_template, false

    INVALID_START_CHRACTERS = ["-", "_", "+", "."]
    INVALID_CHARACTERS = ["\\", "/", "*", "?", "\"", "<", ">", "|", " ", ",", "#", ":"]
    # OpenSearch rejects longer `_id` values for the whole bulk request.
    MAX_ID_BYTES = 512
    # Seconds to wait before each time that write sends temporarily failed items again.
    ITEM_RETRY_WAITS = [0.5, 1, 2]

    # A data stream leaves an empty pipeline out of the bulk request since
    # #205, so it may start with one.
    def empty_pipeline_fails?
      false
    end

    def initialize
      super
      @item_retry_mutex = Mutex.new
      @item_retry_count = 0
      @item_retry_stop_timeout = 10
    end

    # Fluentd stops every plugin before it shuts down the first one. Let the running retries end
    # here, so that their items still reach the outputs in @ERROR. The wait has a limit, because an
    # emit to a full buffer with `overflow_action block` may not end until that output stops too.
    def stop
      super
      deadline = Fluent::Clock.now + @item_retry_stop_timeout
      sleep 0.05 until item_retries_finished? || Fluent::Clock.now >= deadline
      self
    end

    # Every plugin is stopped here, so a blocked emit fails and this wait ends.
    def before_shutdown
      sleep 0.05 until item_retries_finished?
      super
    end

    def item_retries_finished?
      @item_retry_mutex.synchronize { @item_retry_count.zero? }
    end

    def configure(conf)
      super

      @data_stream_template_name = "#{@data_stream_name}_template" if @data_stream_template_name.nil?
      @id_key_accessor = record_accessor_create(@id_key) if @id_key

      # ref. https://opensearch.org/docs/latest/opensearch/data-streams/
      unless placeholder?(:data_stream_name_placeholder, @data_stream_name)
        validate_data_stream_parameters
      else
        @use_placeholder = true
        @data_stream_names = []
      end

      unless @use_placeholder
        begin
          @data_stream_names = [@data_stream_name]
          retry_operate(@max_retry_putting_template,
                        @fail_on_putting_template_retry_exceed,
                        @catch_transport_exception_on_retry) do
            create_index_template(@data_stream_name, @data_stream_template_name)
          end
        rescue => e
          raise Fluent::ConfigError, "Failed to create data stream: <#{@data_stream_name}> #{e.message}"
        end
      end
    end

    def validate_data_stream_parameters
      {"data_stream_name" => @data_stream_name,
       "data_stream_template_name" => @data_stream_template_name}.each do |parameter, value|
        unless valid_data_stream_parameters?(value)
          unless start_with_valid_characters?(value)
            if not_dots?(value)
              raise Fluent::ConfigError, "'#{parameter}' must not start with #{INVALID_START_CHRACTERS.join(",")}: <#{value}>"
            else
              raise Fluent::ConfigError, "'#{parameter}' must not be . or ..: <#{value}>"
            end
          end
          unless valid_characters?(value)
            raise Fluent::ConfigError, "'#{parameter}' must not contain invalid characters #{INVALID_CHARACTERS.join(",")}: <#{value}>"
          end
          unless lowercase_only?(value)
            raise Fluent::ConfigError, "'#{parameter}' must be lowercase only: <#{value}>"
          end
          if value.bytes.size > 255
            raise Fluent::ConfigError, "'#{parameter}' must not be longer than 255 bytes: <#{value}>"
          end
        end
      end
    end

    def create_index_template(datastream_name, template_name, host = nil)
      # Create index template from file
      if !dry_run?
        if @template_file
          return if data_stream_exist?(datastream_name, host) or template_exists?(template_name, host)
          template_installation_actual(template_name, @customize_template, @application_name, datastream_name, host)
        else # Create default index template
          return if data_stream_exist?(datastream_name, host) or template_exists?(template_name, host)
          body = {
            "index_patterns" => ["#{datastream_name}*"],
            "data_stream" => {},
          }

          params = {
            name: template_name,
            body: body
          }
          retry_operate(@max_retry_putting_template,
                        @fail_on_putting_template_retry_exceed,
                        @catch_transport_exception_on_retry) do
            client(host).indices.put_index_template(params)
          end
        end
      end
    end

    def data_stream_exist?(datastream_name, host = nil)
      params = {
        name: datastream_name
      }
      begin
        # TODO: Use X-Pack equivalent performing DataStream operation method on the following line
        response = client(host).perform_request('GET', "/_data_stream/#{datastream_name}", {}, params)
        return (not response.is_a?(OpenSearch::Transport::Transport::Errors::NotFound))
      rescue OpenSearch::Transport::Transport::Errors::NotFound => e
        log.info "Specified data stream does not exist. Will be created: <#{e}>"
        return false
      end
    end

    def template_exists?(name, host = nil)
      if @use_legacy_template
        client(host).indices.get_template(:name => name)
      else
        client(host).indices.get_index_template(:name => name)
      end
      return true
    rescue OpenSearch::Transport::Transport::Errors::NotFound
      return false
    end

    def valid_data_stream_parameters?(data_stream_parameter)
      lowercase_only?(data_stream_parameter) and
        valid_characters?(data_stream_parameter) and
        start_with_valid_characters?(data_stream_parameter) and
        not_dots?(data_stream_parameter) and
        data_stream_parameter.bytes.size <= 255
    end

    def lowercase_only?(data_stream_parameter)
      data_stream_parameter.downcase == data_stream_parameter
    end

    def valid_characters?(data_stream_parameter)
      not (INVALID_CHARACTERS.each.any? do |v| data_stream_parameter.include?(v) end)
    end

    def start_with_valid_characters?(data_stream_parameter)
      not (INVALID_START_CHRACTERS.each.any? do |v| data_stream_parameter.start_with?(v) end)
    end

    def not_dots?(data_stream_parameter)
      not (data_stream_parameter == "." or data_stream_parameter == "..")
    end

    def client_library_version
      OpenSearch::VERSION
    end

    def multi_workers_ready?
      true
    end

    def write(chunk)
      data_stream_name = @data_stream_name
      data_stream_template_name = @data_stream_template_name
      host = nil
      if @use_placeholder
        host = expand_host_placeholders(chunk)
        data_stream_name = extract_placeholders(@data_stream_name, chunk).downcase
        data_stream_template_name = extract_placeholders(@data_stream_template_name, chunk).downcase
        begin
          create_index_template(data_stream_name, data_stream_template_name, host)
        rescue => e
          raise Fluent::ConfigError, "Failed to create data stream: <#{data_stream_name}> #{e.message}"
        end
      end

      bulk_message = ""
      headers = {
        CREATE_OP => {}
      }
      tag = chunk.metadata.tag
      records = []
      invalid_records = []
      chunk.msgpack_each do |time, record|
        next unless record.is_a? Hash
        begin
          if record.has_key?(TIMESTAMP_FIELD)
            rts = record[TIMESTAMP_FIELD]
            dt = parse_time(rts, time, tag)
          elsif record.has_key?(@time_key)
            rts = record[@time_key]
            dt = parse_time(rts, time, tag)
          else
            dt = Time.at(time).to_datetime
          end
          record.merge!({"@timestamp" => dt.iso8601(@time_precision)})
          if @include_tag_key
            record[@tag_key] = tag
          end
          meta = {}
          if @id_key_accessor
            id = @id_key_accessor.call(record)
            meta["_id".freeze] = validate_document_id(id) unless id.nil? || id == ""
          end
          if @remove_keys
            @remove_keys.each { |key| record.delete(key) }
          end
          offset = bulk_message.bytesize
          bulk_message = append_record_to_messages(CREATE_OP, meta, headers, record, bulk_message)
          records << [time, record, offset, bulk_message.bytesize - offset]
        rescue => e
          next unless emit_error_label_event?
          if @pipeline
            invalid_records << [time, record, e]
          else
            router.emit_error_event(tag, time, record, e)
          end
        end
      end

      # With a pipeline, the invalid records go to @ERROR after it is
      # expanded. If it cannot be built, the whole chunk is backed up, and the
      # invalid records are not also sent to @ERROR. Without a pipeline, they
      # go to @ERROR in the loop, as before. Fluentd sets router to nil when
      # the output shuts down, so a later emit can fail after a long loop.
      pipeline = extract_placeholders(@pipeline, chunk) if @pipeline && !records.empty?
      if emit_error_label_event?
        invalid_records.each { |time, record, e| router.emit_error_event(tag, time, record, e) }
      end
      return if bulk_message.to_s.empty?

      params = {
        index: data_stream_name,
        body: bulk_message
      }
      params[:pipeline] = pipeline if pipeline && !pipeline.empty?
      begin
        response = client(host).bulk(params)
        if response['errors']
          duplicate_count = response['items'].count { |item| item.values.first['status'] == 409 }
          log.debug "Skipped #{duplicate_count} duplicate item(s) in Data Stream: #{data_stream_name}" if duplicate_count > 0
          failed = response['items'].zip(records).select { |item, _record| failed_item?(item) }
          temporary, permanent = failed.partition { |item, record| record && !stopped? && retryable_item?(item) }
          # Fluentd can stop during the retries, so the other failed items must not wait.
          report_failed_items(tag, data_stream_name, permanent)
          retry_items(tag, data_stream_name, host, params, temporary) unless temporary.empty?
        end
      rescue => e
        raise RecoverableRequestFailure, "could not push logs to OpenSearch cluster (#{data_stream_name}): #{e.message}"
      end
    end

    # Data streams only accept `create`, so a 409 means a document with the same `_id` was
    # already indexed (for example by an earlier try of the same chunk). Like the regular
    # output, count it as a duplicate rather than a failure.
    def failed_item?(item)
      status = item.values.first['status']
      status >= 300 && status != 409
    end

    # A 503 status is usually temporary, such as unavailable_shards_exception. A 500 can be
    # permanent, for example when a `fail` or `dissect` ingest processor rejects the document.
    # The types that the user or the defaults set as unrecoverable are not retried.
    def retryable_item?(item)
      result = item.values.first
      type = item_error_type(item)
      result['status'] == 503 &&
        !@unrecoverable_error_types.include?(type) && !@unrecoverable_record_types.include?(type)
    end

    def item_error_type(item)
      error = item.values.first['error']
      error.is_a?(Hash) ? error['type'] : error
    end

    # Sends only the failed items again, a limited number of times. A failed request counts as one
    # try and is not raised, because Fluentd would send the whole chunk again, with the records
    # that are already indexed.
    def retry_items(tag, data_stream_name, host, params, failed)
      @item_retry_mutex.synchronize { @item_retry_count += 1 }
      ITEM_RETRY_WAITS.each do |seconds|
        item = failed.first.first
        log.warn "Retrying #{failed.size} item(s) in Data Stream: #{data_stream_name}, for example " \
                 "status #{item.values.first['status']}: #{item_error_type(item)}"
        break unless wait_for_item_retry(seconds)

        begin
          body = failed.map { |_item, (_time, _record, offset, size)| params[:body].byteslice(offset, size) }.join
          items = client(host).bulk(params.merge(body: body))['items']
          raise "the response does not have #{failed.size} item(s)" unless items.is_a?(Array) && items.size == failed.size
          still_failed = items.zip(failed.map(&:last)).select { |new_item, _record| failed_item?(new_item) }
        rescue => e
          log.warn "Could not retry item(s) in Data Stream: #{data_stream_name}", error: e
          next
        end

        failed, permanent = still_failed.partition { |new_item, _record| retryable_item?(new_item) }
        report_failed_items(tag, data_stream_name, permanent)
        return if failed.empty?
      end
      report_failed_items(tag, data_stream_name, failed)
    ensure
      @item_retry_mutex.synchronize { @item_retry_count -= 1 }
    end

    # Returns false as soon as Fluentd stops. The items must not wait any longer then.
    def wait_for_item_retry(seconds)
      deadline = Fluent::Clock.now + seconds
      sleep 0.05 until stopped? || Fluent::Clock.now >= deadline
      !stopped?
    end

    def report_failed_items(tag, data_stream_name, failed)
      return if failed.empty?

      log.error "Could not bulk insert to Data Stream: #{data_stream_name}, #{failed.size} item(s) failed."
      return unless emit_error_label_event?

      failed.each do |item, (time, record)|
        next if record.nil?
        result = item.values.first
        router.emit_error_event(tag, time, record, RuntimeError.new("status #{result['status']}: #{result['error']}"))
      end
    end

    # Rejects `_id` values that OpenSearch fails for the whole bulk request, so one bad record
    # cannot hold back the rest of the chunk. The record goes to @ERROR instead.
    def validate_document_id(id)
      if id.is_a?(Hash) || id.is_a?(Array)
        raise ArgumentError, "'#{@id_key}' must not be an object or an array to be used as _id"
      end
      if id.to_s.bytesize > MAX_ID_BYTES
        raise ArgumentError, "'#{@id_key}' is longer than #{MAX_ID_BYTES} bytes and cannot be used as _id"
      end
      id
    end

    def append_record_to_messages(op, meta, header, record, msgs)
      header[CREATE_OP] = meta
      append_action_and_body(msgs, header) { record }
      msgs
    end

    def retry_stream_retryable?
      @buffer.storable?
    end
  end
end

