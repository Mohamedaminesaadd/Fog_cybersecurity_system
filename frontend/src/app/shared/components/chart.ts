import { Component, DestroyRef, ElementRef, afterRenderEffect, inject, input, viewChild } from '@angular/core';
import {
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  Chart,
  ChartConfiguration,
  DoughnutController,
  Filler,
  Legend,
  LineController,
  LineElement,
  LinearScale,
  PointElement,
  Tooltip,
} from 'chart.js';

Chart.register(BarController, BarElement, LineController, LineElement, PointElement, DoughnutController, ArcElement,
  CategoryScale, LinearScale, Legend, Tooltip, Filler);
Chart.defaults.color = '#9aa7b8';
Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.08)';
Chart.defaults.font.family = 'Inter, "Segoe UI", system-ui, sans-serif';
Chart.defaults.animation = false; // data refreshes every few seconds: no distracting re-animation

/** A Chart.js chart that follows its configuration input. Without a canvas (tests), nothing is drawn. */
@Component({
  selector: 'app-chart',
  template: `<div class="chart" [style.height.px]="height()">
    <canvas #canvas role="img" [attr.aria-label]="label()"></canvas></div>`,
  styles: '.chart { position: relative; width: 100%; }',
})
export class ChartComponent {
  readonly config = input.required<ChartConfiguration>();
  readonly height = input(260);
  readonly label = input('chart');
  private readonly canvas = viewChild.required<ElementRef<HTMLCanvasElement>>('canvas');
  private chart: Chart | null = null;

  constructor() {
    afterRenderEffect(() => this.render(this.config()));
    inject(DestroyRef).onDestroy(() => this.chart?.destroy());
  }

  private render(config: ChartConfiguration): void {
    if (this.chart && (this.chart.config as ChartConfiguration).type === config.type) {
      this.chart.data = config.data;
      this.chart.options = config.options ?? {};
      this.chart.update();
      return;
    }
    this.chart?.destroy();
    const context = this.canvas().nativeElement.getContext?.('2d');
    if (!context) return; // no canvas support (unit tests)
    this.chart = new Chart(context, { ...config, options: { responsive: true, maintainAspectRatio: false, ...config.options } });
  }
}
