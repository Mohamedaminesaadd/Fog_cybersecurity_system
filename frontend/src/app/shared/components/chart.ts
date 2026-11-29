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

import { PALETTE } from '../theme/palette';

Chart.register(BarController, BarElement, LineController, LineElement, PointElement, DoughnutController, ArcElement,
  CategoryScale, LinearScale, Legend, Tooltip, Filler);

// Dark theme defaults (colours mirror src/styles/_tokens.scss).
Chart.defaults.color = PALETTE.muted;
Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.06)';
Chart.defaults.font.family = 'Inter, "Segoe UI", system-ui, sans-serif';
Chart.defaults.font.size = 12;
Chart.defaults.animation = false; // data refreshes every few seconds: only the first drawing is animated
Chart.defaults.plugins.legend.labels.usePointStyle = true;
Chart.defaults.plugins.legend.labels.pointStyle = 'circle';
Chart.defaults.plugins.legend.labels.boxWidth = 8;
Chart.defaults.plugins.legend.labels.boxHeight = 8;
Chart.defaults.plugins.legend.labels.padding = 16;
Chart.defaults.plugins.legend.labels.color = '#D4D4D8';
Chart.defaults.plugins.tooltip.backgroundColor = '#2A2B36';
Chart.defaults.plugins.tooltip.borderColor = 'rgba(255, 255, 255, 0.14)';
Chart.defaults.plugins.tooltip.borderWidth = 1;
Chart.defaults.plugins.tooltip.padding = 10;
Chart.defaults.plugins.tooltip.cornerRadius = 8;
Chart.defaults.plugins.tooltip.titleColor = PALETTE.text;
Chart.defaults.plugins.tooltip.bodyColor = '#D4D4D8';
Chart.defaults.plugins.tooltip.usePointStyle = true;
Chart.defaults.elements.bar.borderRadius = 4;
Chart.defaults.elements.arc.borderWidth = 0;
Chart.defaults.elements.line.borderWidth = 2;
Chart.defaults.elements.point.radius = 0;
Chart.defaults.elements.point.hoverRadius = 4;

const FIRST_DRAW = { duration: 700, easing: 'easeOutQuart' } as const;

/** A Chart.js chart that follows its configuration input. Without a canvas (tests), nothing is drawn. */
@Component({
  selector: 'app-chart',
  template: `<div class="chart" [style.height.px]="height()">
    <canvas #canvas role="img" [attr.aria-label]="label()"></canvas></div>`,
  styles: '.chart { position: relative; width: 100%; animation: fs-fade 400ms ease both; }',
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
    const options = { responsive: true, maintainAspectRatio: false, ...config.options };
    if (this.chart && (this.chart.config as ChartConfiguration).type === config.type) {
      this.chart.data = config.data;
      this.chart.options = options;
      this.chart.update('none');
      return;
    }
    this.chart?.destroy();
    const context = this.canvas().nativeElement.getContext?.('2d');
    if (!context) return; // no canvas support (unit tests)
    this.chart = new Chart(context, { ...config, options: { animation: FIRST_DRAW, ...options } });
  }
}
