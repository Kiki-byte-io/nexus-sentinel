/**
 * Chart.js initialization for NEXUS//SENTINEL Lab 1.
 * Reads @theme CSS variables via getComputedStyle and waits for document.fonts.ready.
 */
(() => {
  "use strict";

  function hexToRgba(hex, alpha) {
    const clean = hex.trim().replace("#", "");
    if (clean.length !== 6) return hex;
    const r = Number.parseInt(clean.slice(0, 2), 16);
    const g = Number.parseInt(clean.slice(2, 4), 16);
    const b = Number.parseInt(clean.slice(4, 6), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function readThemeTokens() {
    const styles = getComputedStyle(document.documentElement);
    const read = (name, fallback) => styles.getPropertyValue(name).trim() || fallback;
    return {
      surface: read("--color-surface", "#121826"),
      border: read("--color-border", "#263042"),
      borderStrong: read("--color-border-strong", "#5F6B85"),
      text: read("--color-text", "#E6EAF2"),
      muted: read("--color-muted", "#8A94A8"),
      accent: read("--color-accent", "#22D3EE"),
      critical: read("--color-critical", "#F43F5E"),
      warn: read("--color-warn", "#F59E0B"),
      fontSans: read("--font-sans", "Inter, ui-sans-serif, system-ui, sans-serif"),
      fontMono: read("--font-mono", '"JetBrains Mono", ui-monospace, monospace')
    };
  }

  function drawCharts() {
    if (typeof window.Chart === "undefined" || !window.NEXUS_MOCK_DATA) {
      return;
    }

    const data = window.NEXUS_MOCK_DATA;
    const tokens = readThemeTokens();
    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const animationConfig = prefersReducedMotion ? false : { duration: 600 };

    Chart.defaults.color = tokens.muted;
    Chart.defaults.font.family = tokens.fontSans;
    Chart.defaults.font.size = 12;

    const lineCanvas = document.getElementById("chart-auth-hourly");
    const doughnutCanvas = document.getElementById("chart-attack-types");
    const barCanvas = document.getElementById("chart-top-ips");

    if (lineCanvas) {
      new Chart(lineCanvas, {
        type: "line",
        data: {
          labels: [...data.hours],
          datasets: [
            {
              label: "Successful",
              data: [...data.success],
              borderColor: tokens.accent,
              backgroundColor: hexToRgba(tokens.accent, 0.14),
              borderWidth: 2,
              pointRadius: 2,
              pointHoverRadius: 4,
              tension: 0.3,
              fill: true
            },
            {
              label: "Failed",
              data: [...data.failed],
              borderColor: tokens.critical,
              backgroundColor: hexToRgba(tokens.critical, 0.14),
              borderWidth: 2,
              pointRadius: 2,
              pointHoverRadius: 4,
              tension: 0.3,
              fill: true
            }
          ]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: animationConfig,
          interaction: {
            mode: "index",
            intersect: false
          },
          plugins: {
            legend: {
              position: "top",
              align: "end",
              labels: {
                color: tokens.text,
                boxWidth: 12,
                padding: 12,
                usePointStyle: true,
                pointStyle: "rect"
              }
            },
            tooltip: {
              backgroundColor: tokens.surface,
              borderColor: tokens.borderStrong,
              borderWidth: 1,
              titleColor: tokens.text,
              bodyColor: tokens.text
            }
          },
          scales: {
            x: {
              grid: {
                color: hexToRgba(tokens.border, 0.6)
              },
              ticks: {
                color: tokens.muted,
                maxTicksLimit: 6,
                maxRotation: 0,
                font: {
                  family: tokens.fontMono,
                  size: 11
                }
              }
            },
            y: {
              beginAtZero: true,
              grid: {
                color: hexToRgba(tokens.border, 0.6)
              },
              ticks: {
                color: tokens.muted,
                font: {
                  family: tokens.fontMono,
                  size: 11
                }
              }
            }
          }
        }
      });
    }

    if (doughnutCanvas) {
      const attackLabels = Object.keys(data.attackTypes);
      const attackValues = Object.values(data.attackTypes);

      new Chart(doughnutCanvas, {
        type: "doughnut",
        data: {
          labels: attackLabels,
          datasets: [
            {
              label: "Attack volume",
              data: attackValues,
              backgroundColor: [
                tokens.critical,
                tokens.warn,
                tokens.accent,
                tokens.borderStrong
              ],
              borderColor: tokens.surface,
              borderWidth: 2,
              hoverOffset: 4
            }
          ]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: animationConfig,
          cutout: "62%",
          plugins: {
            legend: {
              position: "bottom",
              labels: {
                color: tokens.text,
                boxWidth: 12,
                padding: 12
              }
            },
            tooltip: {
              backgroundColor: tokens.surface,
              borderColor: tokens.borderStrong,
              borderWidth: 1,
              titleColor: tokens.text,
              bodyColor: tokens.text
            }
          }
        }
      });
    }

    if (barCanvas) {
      const ipLabels = data.topIps.map(([ip]) => ip);
      const ipCounts = data.topIps.map(([, count]) => count);

      new Chart(barCanvas, {
        type: "bar",
        data: {
          labels: ipLabels,
          datasets: [
            {
              label: "Blocked attempts (24 h)",
              data: ipCounts,
              backgroundColor: hexToRgba(tokens.critical, 0.85),
              borderColor: tokens.critical,
              borderWidth: 1,
              barPercentage: 0.65
            }
          ]
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          animation: animationConfig,
          layout: {
            padding: {
              left: 4,
              right: 12
            }
          },
          plugins: {
            legend: {
              display: false
            },
            tooltip: {
              backgroundColor: tokens.surface,
              borderColor: tokens.borderStrong,
              borderWidth: 1,
              titleColor: tokens.text,
              bodyColor: tokens.text
            }
          },
          scales: {
            x: {
              beginAtZero: true,
              grid: {
                color: hexToRgba(tokens.border, 0.6)
              },
              ticks: {
                color: tokens.muted,
                font: {
                  family: tokens.fontMono,
                  size: 11
                }
              }
            },
            y: {
              grid: {
                display: false
              },
              ticks: {
                color: tokens.text,
                font: {
                  family: tokens.fontMono,
                  size: 12
                }
              }
            }
          }
        }
      });
    }
  }

  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(drawCharts);
  } else {
    window.addEventListener("load", drawCharts);
  }
})();
