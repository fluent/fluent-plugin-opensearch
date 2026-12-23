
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

    # A data stream leaves an empty pipeline out of the bulk request since
    # #205, so it may start with one.
    def empty_pipeline_fails?
      false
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
      chunk.enum_for(:msgpack_each).with_index do |(time, record), position|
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
          bulk_message = append_record_to_messages(CREATE_OP, meta, headers, record, bulk_message)
          records << [time, record, position]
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
          failed_count = response['items'].count { |item| failed_item?(item) }
          duplicate_count = response['items'].count { |item| item.values.first['status'] == 409 }
          log.debug "Skipped #{duplicate_count} duplicate item(s) in Data Stream: #{data_stream_name}" if duplicate_count > 0
          log.error "Could not bulk insert to Data Stream: #{data_stream_name}, #{failed_count} item(s) failed." if failed_count > 0
          retryable = response['items'].zip(records).select { |item, record| record && retryable_item?(item) }
          retry_positions = retryable.map { |_item, (_time, _record, position)| position }
          emit_retry_stream(tag, chunk, retry_positions) unless retry_positions.empty?
          if emit_error_label_event?
            response['items'].each_with_index do |item, idx|
              next if !failed_item?(item) || retryable_item?(item)
              status = item.values.first['status']
              time, record = records[idx]
              next if record.nil?
              error_info = item.values.first['error']
              router.emit_error_event(tag, time, record, RuntimeError.new("status #{status}: #{error_info}"))
            end
          end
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

    # A 5xx status is a temporary failure, such as 503 unavailable_shards_exception. The types
    # that the user or the defaults set as unrecoverable are not retried.
    def retryable_item?(item)
      result = item.values.first
      error = result['error']
      type = error['type'] if error.is_a?(Hash)
      result['status'] >= 500 &&
        !@unrecoverable_error_types.include?(type) && !@unrecoverable_record_types.include?(type)
    end

    # Emits the records at the positions in the chunk again, like the regular output. It reads
    # them from the chunk, because write has changed its copies (`remove_keys` for example).
    def emit_retry_stream(tag, chunk, positions)
      raise RetryStreamEmitFailure, "buffer is full." unless retry_stream_retryable?

      positions = positions.to_set
      retry_stream = Fluent::MultiEventStream.new
      chunk.enum_for(:msgpack_each).with_index do |(time, record), position|
        retry_stream.add(time, record) if positions.include?(position)
      end
      log.debug "Retrying #{positions.size} item(s) in Data Stream"
      router.emit_stream(@retry_tag || tag, retry_stream)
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

