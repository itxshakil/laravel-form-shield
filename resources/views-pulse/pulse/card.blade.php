<x-pulse::card :cols="$cols" :rows="$rows" :class="$class">
    <x-pulse::card-header
        name="Form Shield"
        x-bind:title="`Time: {{ number_format($time) }}ms; Run at: ${formatDate('{{ $runAt }}')};`"
        details="past {{ $this->periodForHumans() }}"
    >
        <x-slot:icon>
            <x-pulse::icons.scale />
        </x-slot:icon>
    </x-pulse::card-header>

    <x-pulse::scroll :expand="$expand" wire:poll.5s="">
        @if ($policies === [])
            <x-pulse::no-results />
        @else
            <x-pulse::table>
                <colgroup>
                    <col width="100%" />
                    <col width="0%" />
                </colgroup>
                <x-pulse::thead>
                    <tr>
                        <x-pulse::th>Policy and action</x-pulse::th>
                        <x-pulse::th class="text-right">Count</x-pulse::th>
                    </tr>
                </x-pulse::thead>
                <tbody>
                    @foreach ($policies as $policy => $actions)
                        @foreach ($actions as $action => $count)
                            <tr wire:key="action-{{ $policy }}-{{ $action }}">
                                <x-pulse::td class="max-w-[1px]">
                                    <code class="block text-xs text-gray-900 dark:text-gray-100 truncate" title="{{ $policy }}">{{ $policy }}</code>
                                    <p class="mt-1 text-xs text-gray-500 dark:text-gray-400 truncate">{{ $action }}</p>
                                </x-pulse::td>
                                <x-pulse::td numeric class="text-gray-700 dark:text-gray-300 font-bold">{{ number_format($count) }}</x-pulse::td>
                            </tr>
                        @endforeach
                    @endforeach
                </tbody>
            </x-pulse::table>

            @foreach (['Top reasons' => $reasons, 'Top campaigns' => $campaigns] as $title => $rows)
                @if ($rows !== [])
                    <x-pulse::table class="mt-4">
                        <colgroup>
                            <col width="100%" />
                            <col width="0%" />
                        </colgroup>
                        <x-pulse::thead>
                            <tr>
                                <x-pulse::th>{{ $title }}</x-pulse::th>
                                <x-pulse::th class="text-right">Count</x-pulse::th>
                            </tr>
                        </x-pulse::thead>
                        <tbody>
                            @foreach ($rows as $name => $count)
                                <tr wire:key="{{ Illuminate\Support\Str::slug($title) }}-{{ $name }}">
                                    <x-pulse::td class="max-w-[1px]">
                                        <code class="block text-xs text-gray-900 dark:text-gray-100 truncate" title="{{ $name }}">{{ $name }}</code>
                                    </x-pulse::td>
                                    <x-pulse::td numeric class="text-gray-700 dark:text-gray-300 font-bold">{{ number_format($count) }}</x-pulse::td>
                                </tr>
                            @endforeach
                        </tbody>
                    </x-pulse::table>
                @endif
            @endforeach
        @endif
    </x-pulse::scroll>
</x-pulse::card>
