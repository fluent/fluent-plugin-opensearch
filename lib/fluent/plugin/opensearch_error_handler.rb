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

require 'set'
require 'fluent/event'
require 'fluent/error'
require_relative 'opensearch_constants'

class Fluent::Plugin::OpenSearchErrorHandler
  include Fluent::Plugin::OpenSearchConstants

  attr_accessor :bulk_message_count
  class OpenSearchVersionMismatch < Fluent::UnrecoverableError; end
  class OpenSearchSubmitMismatch < Fluent::UnrecoverableError; end
  class OpenSearchRequestAbortError < Fluent::UnrecoverableError; end
  class OpenSearchError < StandardError; end
  class RouterUnavailableError < NoMethodError; end

  def initialize(plugin)
    @plugin = plugin
  end

  def unrecoverable_error_types
    @plugin.unrecoverable_error_types
  end

  def unrecoverable_error?(type)
    unrecoverable_error_types.include?(type)
  end

  def unrecoverable_record_types
    @plugin.unrecoverable_record_types
  end

  def unrecoverable_record_error?(type)
    unrecoverable_record_types.include?(type)
  end

  def log_os_400_reason(&block)
    if @plugin.log_os_400_reason
      block.call
    else
      @plugin.log.on_debug(&block)
    end
  end

  def emit_error_label_event?
    !!@plugin.emit_error_label_event
  end

  def emit_error_event(tag, time, record, error)
    router = @plugin.router
    raise RouterUnavailableError, "cannot emit an error event because the router is not available" unless router
    router.emit_error_event(tag, time, record, error)
  end

  # positions are the positions in the chunk of the records that were sent
  # in this request. Without them, the request had every record of the chunk.
  def handle_error(response, tag, chunk, bulk_message_count, extracted_values, positions = nil)
    items = response['items']
    if items.nil? || !items.is_a?(Array)
      raise OpenSearchVersionMismatch, "The response format was unrecognized: #{response}"
    end
    if bulk_message_count != items.length
      raise OpenSearchSubmitMismatch, "The number of records submitted #{bulk_message_count} do not match the number returned #{items.length}. Unable to process bulk response."
    end
    retry_stream = Fluent::MultiEventStream.new
    stats = Hash.new(0)
    meta = {}
    header = {}
    affinity_target_indices = @plugin.get_affinity_target_indices(chunk)
    positions = positions&.to_set
    chunk.enum_for(:msgpack_each).with_index do |(time, rawrecord), position|
      bulk_message = ''
      next if positions && !positions.include?(position)
      next unless rawrecord.is_a? Hash
      begin
        # we need a deep copy for process_message to alter
        processrecord = Marshal.load(Marshal.dump(rawrecord))
        meta, header, record = @plugin.process_message(tag, meta, header, time, processrecord, affinity_target_indices, extracted_values)
        next unless @plugin.append_record_to_messages(@plugin.write_operation, meta, header, record, bulk_message)
      rescue => e
        @plugin.log.debug("Exception in error handler during deep copy: #{e}")
        stats[:bad_chunk_record] += 1
        next
      end
      item = items.shift
      if item.is_a?(Hash) && item.has_key?(@plugin.write_operation)
        write_operation = @plugin.write_operation
      elsif INDEX_OP == @plugin.write_operation && item.is_a?(Hash) && item.has_key?(CREATE_OP)
        write_operation = CREATE_OP
      elsif UPSERT_OP == @plugin.write_operation && item.is_a?(Hash) && item.has_key?(UPDATE_OP)
        write_operation = UPDATE_OP
      elsif item.nil?
        stats[:errors_nil_resp] += 1
        next
      else
        # When we don't have an expected ops field, something changed in the API
        # expected return values.
        stats[:errors_bad_resp] += 1
        next
      end
      if item[write_operation].has_key?('status')
        status = item[write_operation]['status']
      else
        # When we don't have a status field, something changed in the API
        # expected return values.
        stats[:errors_bad_resp] += 1
        next
      end
      case
      when [200, 201].include?(status)
        stats[:successes] += 1
      when CREATE_OP == write_operation && 409 == status
        stats[:duplicates] += 1
      when 400 == status
        stats[:bad_argument] += 1
        reason = ""
        log_os_400_reason do
          if item[write_operation].has_key?('error') && item[write_operation]['error'].has_key?('type')
            reason = " [error type]: #{item[write_operation]['error']['type']}"
          end
          if item[write_operation].has_key?('error') && item[write_operation]['error'].has_key?('reason')
            reason += " [reason]: \'#{item[write_operation]['error']['reason']}\'"
          end
        end
        if emit_error_label_event?
          emit_error_event(tag, time, rawrecord, OpenSearchError.new("400 - Rejected by OpenSearch#{reason}"))
        end
      else
        if item[write_operation]['error'].is_a?(String)
          reason = item[write_operation]['error']
          stats[:errors_block_resp] += 1
          if emit_error_label_event?
            emit_error_event(tag, time, rawrecord, OpenSearchError.new("#{status} - #{reason}"))
          end
          next
        elsif item[write_operation].has_key?('error') && item[write_operation]['error'].has_key?('type')
          type = item[write_operation]['error']['type']
          stats[type] += 1
          if unrecoverable_error?(type)
            raise OpenSearchRequestAbortError, "Rejected OpenSearch due to #{type}"
          end
          if unrecoverable_record_error?(type)
            if emit_error_label_event?
              reason = item[write_operation]['error']['reason']
              emit_error_event(tag, time, rawrecord, OpenSearchError.new("#{status} - #{type}: #{reason}"))
            end
            next
          else
            retry_stream.add(time, rawrecord) unless unrecoverable_record_error?(type)
          end
        else
          # When we don't have a type field, something changed in the API
          # expected return values.
          stats[:errors_bad_resp] += 1
          if emit_error_label_event?
            emit_error_event(tag, time, rawrecord, OpenSearchError.new("#{status} - No error type provided in the response"))
          end
          next
        end
      end
    end
    @plugin.log.on_debug do
      msg = ["Indexed (op = #{@plugin.write_operation})"]
      stats.each_pair { |key, value| msg << "#{value} #{key}" }
      @plugin.log.debug msg.join(', ')
    end
    raise Fluent::Plugin::OpenSearchOutput::RetryStreamError.new(retry_stream) unless retry_stream.empty?
  end
end
